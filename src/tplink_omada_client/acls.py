"""Pure, family-aware ACL validation and detached request previews."""

import re
from dataclasses import asdict

from .acl_bindings import binding_dependency_data, observed_switch_binding, serialize_switch_binding
from .acl_models import (
    AclCreate,
    AclFamily,
    AclHandoff,
    AclIdentity,
    AclPolicy,
    AclPreview,
    AclReferences,
    AclSelector,
    AclSnapshot,
    AclUpdate,
    AllPortsBinding,
    CustomPortsBinding,
    EapAclCreate,
    EapAclUpdate,
    EtherType,
    GatewayAclCreate,
    GatewayAclUpdate,
    GatewayDirection,
    GatewayStates,
    ReferenceKind,
    SelectorKind,
    SwitchAclCreate,
    SwitchAclUpdate,
    VlanBinding,
    _encode,
    _safe_id,
)

# Actual current editor options, not a guessed 0..255 protocol range.
_PROTOCOLS = frozenset({1, 3, 4, 5, 6, 8, 9, 12, 17, 20, 22, 27, 29, 33, 36, 37, 38, 45, 46, 47,
                        50, 51, 57, 58, 81, 88, 89, 93, 94, 97, 98, 103, 108, 112, 115, 124, 132, 133,
                        135, 136, 137, 138, 139, 140, 141, 142})
_V6 = frozenset({6, 7, 14, 15})
_V4 = frozenset({1, 2, 8, 9, 12, 13})
_PORT_GROUP = frozenset({2, 7, 13, 15})
_NEGATED = frozenset({11, 12, 13, 14, 15})
_GROUP_TYPES = {1: 0, 2: 1, 3: 2, 6: 3, 7: 4, 9: 5, 10: 7, 12: 0, 13: 1, 14: 3, 15: 4}
_SWITCH_SELECTORS = frozenset({0, 1, 2, 3, 6, 7})
_EAP_SELECTORS = frozenset({0, 1, 2, 6, 7})
_ENDPOINT = "setting/firewall/acls"
_RULE_METADATA = frozenset({"id", "siteId", "index", "resource"})
_COMMON_FIELDS = frozenset({"type", "name", "status", "policy", "protocols", "sourceType", "sourceIds",
                            "destinationType", "destinationIds"})
_SWITCH_FIELDS = frozenset({"bindingType", "networkId", "bindingBridgeVlan", "customAclPorts", "customAclOsws",
                            "customAclStacks", "etherType", "timeRangeId"})
_GATEWAY_FIELDS = frozenset({"direction", "stateMode", "states", "timeRangeId", "syslog", "ipSec"})


def resolve_acl_target(target: str, snapshot: AclSnapshot, *, family: AclFamily | None = None,
                       by_id: bool = False) -> AclIdentity:
    """Prefer an exact ID; bind an unambiguous exact name once, without repair."""
    if not isinstance(target, str) or not target.strip() or (family is not None and family != snapshot.family):
        raise ValueError("Invalid ACL target or family")
    if by_id:
        _safe_id(target)
    matches = [rule for rule in snapshot.rules if rule.id == target]
    if not matches and not by_id:
        matches = [rule for rule in snapshot.rules if rule.name == target]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous ACL target; specify its family and exact ID")
    return AclIdentity(snapshot.family, _safe_id(matches[0].id))


def _family(request: AclCreate) -> AclFamily:
    if isinstance(request, GatewayAclCreate):
        return AclFamily.GATEWAY
    if isinstance(request, SwitchAclCreate):
        return AclFamily.SWITCH
    if isinstance(request, EapAclCreate):
        return AclFamily.EAP
    raise TypeError("Expected a family-specific ACL request, not a raw payload")


def _resource_allowed(resource) -> None:
    if type(resource) is not int or resource not in {-2, -1, 0, 1, 2}:
        raise ValueError("Unrecognised ACL ownership/protection profile")
    if resource == -2:
        raise ValueError("Controller forbids overriding this protected ACL scope")


def _scope(family: AclFamily, snapshot: AclSnapshot, references: AclReferences) -> None:
    if family != snapshot.family or references.family != family or references.context != snapshot.context:
        raise ValueError("ACL request, snapshot and references must share controller/site/family")
    _resource_allowed(snapshot.capabilities.get("resource", -1))
    if family is AclFamily.GATEWAY:
        metadata = references.metadata
        if type(metadata.get("gateway_mode")) is not int or metadata["gateway_mode"] != 0:
            raise ValueError("Profile-based gateway ACL mode is not established; no mode change was attempted")
        if metadata.get("gateway_available") is not True:
            raise ValueError("Gateway ACL scope is not currently available")


def _boolean(value: bool) -> bool:
    if type(value) is not bool:
        raise TypeError("ACL enabled/condition flags require literal booleans")
    return value


def _name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError("ACL name must be nonblank without surrounding whitespace")
    if len(value.encode("utf-16-le")) // 2 > 512 or "\x00" in value:
        raise ValueError("ACL name exceeds the controller's 512 UTF-16-unit limit or contains NUL")
    return value


def protocol_options(family: AclFamily, capabilities: dict) -> frozenset[int]:
    """Exact source-defined options, including the switch's exclusion of AH51."""
    options = _PROTOCOLS - {51} if family is AclFamily.SWITCH else _PROTOCOLS
    if family is AclFamily.GATEWAY and capabilities.get("supportIpv6") is not True:
        options = options - {58}
    return frozenset(options)


def _protocols(values: tuple[int, ...], family: AclFamily, capabilities: dict) -> list[int]:
    if not values or any(type(value) is not int for value in values) or len(set(values)) != len(values):
        raise ValueError("ACL protocols must be explicit, nonempty and unique integer choices")
    if tuple(values) == (256,):
        return [256]
    options = protocol_options(family, capabilities)
    if not set(values) <= options:
        raise ValueError("Unsupported ACL protocol or mixed all-protocol marker")
    return [256] if set(values) == options else list(values)


def _selector_refs(selector: AclSelector, references: AclReferences):
    if not isinstance(selector, AclSelector) or not isinstance(selector.kind, SelectorKind):
        raise TypeError("Expected a typed ACL selector")
    if selector.kind is SelectorKind.MANAGEMENT:
        if selector.ids:
            raise ValueError("Management destination must use its explicit empty reference collection")
        return []
    if not selector.ids or any(not isinstance(value, str) or not value for value in selector.ids):
        raise ValueError("ACL selector references cannot be empty or implicitly mean any")
    if len(set(selector.ids)) != len(selector.ids):
        raise ValueError("Duplicate ACL selector references")
    if selector.kind in _GROUP_TYPES:
        return [references.find(ReferenceKind.GROUP, value, group_type=_GROUP_TYPES[selector.kind]) for value in selector.ids]
    kind = {SelectorKind.NETWORK: ReferenceKind.NETWORK, SelectorKind.NOT_NETWORK: ReferenceKind.NETWORK,
            SelectorKind.SSID: ReferenceKind.SSID, SelectorKind.COUNTRY: ReferenceKind.COUNTRY}[selector.kind]
    return [references.find(kind, value) for value in selector.ids]


def _gateway_selectors(direction: GatewayDirection, capabilities: dict, references: AclReferences):
    if direction.lan_to_lan:
        source, destination = {0, 2, 11}, {0, 2, 11}
        port_group_capability = "lan_to_lan_ip_port_group"
    else:
        source = {0, 1, 2, 6, 7, 8, 9, 11, 12, 13, 14, 15}
        destination = {1, 2, 6, 7, 8, 9, 12, 13, 14, 15}
        port_group_capability = "ip_port_group"
    incoming = bool(direction.wan_in_ids or direction.vpn_in_ids)
    if capabilities.get("supportWireless") is True and not incoming:
        source.add(4)
    if references.metadata.get(port_group_capability) is not True:
        source.discard(2)
        destination.discard(2)
    if capabilities.get("supportOsgMgtPage") is True and not direction.lan_to_wan:
        destination.add(5)
    if capabilities.get("supportDomainGroup") is True and references.metadata.get("domain_groups_licensed") is True:
        destination.add(10)
    if capabilities.get("supportNot") is not True:
        source -= _NEGATED
        destination -= _NEGATED
    if capabilities.get("supportIpv6") is not True:
        source -= _V6
        destination -= _V6
    country = capabilities.get("supportCountry") is True and references.metadata.get("controller_category") in {"pro", "advanced"}
    if not country or direction.lan_to_wan:
        source -= {8, 9}
    if not country or direction.wan_in_ids:
        destination -= {8, 9}
    return source, destination


def _validate_ref_conditions(selector, other, selected, family, capabilities):
    if (selector.kind in _PORT_GROUP and family is not AclFamily.SWITCH
            and any(not _has_port_mode(ref, 0) for ref in selected)):
        raise ValueError("This ACL family only accepts range-based port-group references")
    if (selector.kind in {SelectorKind.NETWORK, SelectorKind.NOT_NETWORK} and other.kind in _V6
            and any(not _network_ipv6_enabled(ref) for ref in selected)):
        raise ValueError("Network references paired with IPv6 groups require IPv6-enabled networks")
    if (selector.kind is SelectorKind.SSID and family is AclFamily.GATEWAY
            and any(ref.wlan_id != capabilities.get("wlanId") for ref in selected)):
        raise ValueError("SSID reference is outside the gateway's supported WLAN scope")
    if selector.kind is SelectorKind.NOT_IP_GROUP and any(not _negatable_ip_group(ref) for ref in selected):
        raise ValueError("The controller excludes the any/empty IPv4 group from negated matching")


def _has_port_mode(reference, expected: int) -> bool:
    mode = reference.data.get("portType")
    return type(mode) is int and mode == expected


def _network_ipv6_enabled(reference) -> bool:
    config = reference.data.get("lanNetworkIpv6Config")
    return isinstance(config, dict) and config.get("enable") is True


def _negatable_ip_group(reference) -> bool:
    members = reference.data.get("ipList")
    return (isinstance(members, list) and bool(members) and isinstance(members[0], dict)
            and isinstance(members[0].get("ip"), str) and members[0]["ip"] != "0.0.0.0")


def _gateway_match_constraints(source, destination, direction: GatewayDirection) -> None:
    if (direction.lan_to_lan and source.kind is SelectorKind.NETWORK and destination.kind is SelectorKind.NETWORK
            and set(source.ids) & set(destination.ids)):
        raise ValueError("Positive LAN-to-LAN source/destination networks must not overlap")


def _match(source, destination, protocols, snapshot, references, direction=None):
    source_refs, destination_refs = _selector_refs(source, references), _selector_refs(destination, references)
    if snapshot.family is AclFamily.GATEWAY:
        if direction is None:
            raise ValueError("Gateway match validation requires its bound direction")
        _gateway_match_constraints(source, destination, direction)
        source_options, destination_options = _gateway_selectors(direction, snapshot.capabilities, references)
    elif snapshot.family is AclFamily.SWITCH:
        source_options = destination_options = _SWITCH_SELECTORS
    else:
        source_options, destination_options = _EAP_SELECTORS | {4}, _EAP_SELECTORS
    if source.kind not in source_options or destination.kind not in destination_options:
        raise ValueError("ACL selector is not supported in this family/direction/capability scope")
    if (source.kind in _V6 and destination.kind in _V4) or (source.kind in _V4 and destination.kind in _V6):
        raise ValueError("IPv4/country and IPv6 group conditions cannot be mixed")
    if (source.kind in _PORT_GROUP or destination.kind in _PORT_GROUP) and not set(protocols) & {6, 17, 256}:
        raise ValueError("Port-group selectors require TCP or UDP")
    _validate_ref_conditions(source, destination, source_refs, snapshot.family, snapshot.capabilities)
    _validate_ref_conditions(destination, source, destination_refs, snapshot.family, snapshot.capabilities)
    return source_refs + destination_refs


def _direction(value: GatewayDirection, capabilities: dict, references: AclReferences):
    if not isinstance(value, GatewayDirection):
        raise TypeError("Expected a typed gateway direction")
    if type(capabilities.get("supportVpn")) is not bool:
        raise ValueError("Unrecognised gateway direction profile capability")
    lan, wan = _boolean(value.lan_to_lan), _boolean(value.lan_to_wan)
    if not (lan or wan or value.wan_in_ids or value.vpn_in_ids):
        raise ValueError("A gateway direction must be explicitly selected")
    if lan and (wan or value.wan_in_ids or value.vpn_in_ids):
        raise ValueError("LAN-to-LAN is exclusive with other gateway directions")
    if lan and capabilities.get("supportLanToLan") is not True:
        raise ValueError("Controller does not advertise LAN-to-LAN ACL support")
    if (value.wan_in_ids or value.vpn_in_ids) and capabilities.get("supportVpn") is not True:
        raise ValueError("Controller does not advertise incoming WAN/VPN direction support")
    used = []
    for kind, identities in ((ReferenceKind.WAN, value.wan_in_ids), (ReferenceKind.VPN, value.vpn_in_ids)):
        if len(set(identities)) != len(identities):
            raise ValueError("Duplicate gateway direction references")
        used.extend(references.find(kind, identity) for identity in identities)
    return {"lanToLan": lan, "lanToWan": wan, "wanInIds": list(value.wan_in_ids), "vpnInIds": list(value.vpn_in_ids)}, used


def _schedule(identity: str | None, references: AclReferences):
    if identity is None or identity == "":
        return {}, []
    ref = references.find(ReferenceKind.SCHEDULE, identity)
    return {"timeRangeId": identity}, [ref]


def _gateway_state(request: GatewayAclCreate, capabilities: dict):
    payload = {}
    if type(request.state_mode) is not int or request.state_mode not in {0, 1}:
        raise ValueError("Unsupported gateway state mode")
    if capabilities.get("supportLanToLan") is True:
        payload["stateMode"] = request.state_mode
        if request.state_mode == 1:
            if not isinstance(request.states, GatewayStates):
                raise ValueError("Manual gateway state matching requires explicit flags")
            states = {key: _boolean(value) for key, value in asdict(request.states).items()}
            if not any(states.values()):
                raise ValueError("At least one gateway state must be selected")
            payload["states"] = states
        elif request.states is not None:
            raise ValueError("State flags are not editable in automatic mode")
    elif request.state_mode != 0 or request.states is not None or request.schedule_id:
        raise ValueError("Controller does not advertise gateway state/schedule support")
    return payload


def _gateway_fields(request: GatewayAclCreate, snapshot, references):
    payload, used = _gateway_state(request, snapshot.capabilities), []
    _boolean(request.syslog)
    if request.syslog and (snapshot.capabilities.get("supportSyslog") is not True
                          or references.metadata.get("remote_log_enabled") is not True):
        raise ValueError("ACL syslog requires advertised support and separately enabled remote logging")
    payload["syslog"] = request.syslog
    if snapshot.capabilities.get("supportLanToLan") is True:
        schedule, used = _schedule(request.schedule_id, references)
        payload.update(schedule)
    if request.ipsec is not None:
        if type(request.ipsec) is not int or request.ipsec not in {0, 1, 2} or snapshot.capabilities.get("supportVpn") is not False:
            raise ValueError("IPsec matching is only writable in the evidenced legacy gateway profile")
        payload["ipSec"] = request.ipsec
    return payload, used


def _ether_type(value: EtherType, source: AclSelector, destination: AclSelector) -> dict:
    if not isinstance(value, EtherType):
        raise TypeError("Expected a typed EtherType condition")
    if not _boolean(value.enabled):
        return {"enable": False}
    if not isinstance(value.value, str) or not re.fullmatch(r"[0-9a-fA-F]{4}", value.value) or int(value.value, 16) < 0x0600:
        raise ValueError("EtherType requires four hexadecimal digits with a value of at least0600")
    if not (source.kind is SelectorKind.MAC_GROUP and destination.kind is SelectorKind.MAC_GROUP) and value.value != "0800":
        raise ValueError("The controller fixes EtherType to0800 unless both selectors are MAC groups")
    return {"enable": True, "value": value.value}


def _reference_stamp(used, references):
    unique = {(ref.kind.value, ref.group_type, ref.id): ref for ref in used}
    return _encode({"metadata": references.metadata, "references": [
        {"kind": key[0], "groupType": key[1], "id": key[2], "wlanId": ref.wlan_id,
         "data": binding_dependency_data(ref.data) if ref.kind in {ReferenceKind.SWITCH, ReferenceKind.STACK} else ref.data}
        for key, ref in sorted(unique.items(), key=lambda item: (item[0][0], str(item[0][1]), item[0][2]))
    ]})


def _common_create_fields(request: AclCreate, snapshot: AclSnapshot, *, exclude_id: str | None = None) -> dict:
    family = snapshot.family
    name = _name(request.name)
    if any(rule.name == name and rule.id != exclude_id for rule in snapshot.rules):
        raise ValueError("ACL name already exists in this family; create does not perform an upsert")
    if isinstance(request.policy, bool) or request.policy not in {AclPolicy.DENY, AclPolicy.PERMIT}:
        raise ValueError("ACL policy must explicitly select deny or permit")
    protocols = _protocols(request.protocols, family, snapshot.capabilities)
    payload = {"name": name, "type": int(family), "policy": int(request.policy), "protocols": protocols,
               "sourceType": int(request.source.kind), "sourceIds": list(request.source.ids),
               "destinationType": int(request.destination.kind), "destinationIds": list(request.destination.ids)}
    enabled = _boolean(request.enabled)
    if family is AclFamily.GATEWAY and snapshot.capabilities.get("aclDisable") is False:
        if not enabled:
            raise ValueError("Controller does not support disabling gateway ACLs")
    else:
        payload["status"] = enabled
    return payload


def _creation_fields(request: AclCreate, snapshot, references, *, rule_id=None, previous=None):
    payload, direction, used, paired = {}, None, [], False
    if isinstance(request, GatewayAclCreate):
        direction = request.direction
        wire_direction, used = _direction(direction, snapshot.capabilities, references)
        if snapshot.capabilities.get("supportVpn") is True:
            payload["direction"] = wire_direction
        extra, selected = _gateway_fields(request, snapshot, references)
        payload.update(extra)
        used.extend(selected)
    if isinstance(request, SwitchAclCreate):
        attachment, selected = serialize_switch_binding(request.binding, references, enabled=request.enabled,
                                                        modern=_modern_switch_match(request.source, request.destination, references),
                                                        rule_id=rule_id, previous=previous)
        payload.update(attachment)
        used.extend(selected)
        payload["etherType"] = _ether_type(request.ether_type, request.source, request.destination)
        extra, selected = _schedule(request.schedule_id, references)
        payload.update(extra)
        used.extend(selected)
        paired = _boolean(request.bi_directional)
        payload["biDirectional"] = paired
    elif isinstance(request, GatewayAclCreate):
        paired = _boolean(request.bi_directional)
        if paired and not request.direction.lan_to_lan:
            raise ValueError("Bidirectional gateway creation requires LAN-to-LAN")
        if request.direction.lan_to_lan:
            payload["biDirectional"] = paired
    return payload, used, direction, paired


def _modern_switch_match(source, destination, references) -> bool:
    if source.kind in _V6 or destination.kind in _V6:
        return True
    for selector in (source, destination):
        if (selector.kind is SelectorKind.IP_PORT_GROUP
                and any(_has_port_mode(references.find(ReferenceKind.GROUP, identity, group_type=1), 1)
                        for identity in selector.ids)):
            return True
    return False


def _reject_management_deny(request: AclCreate) -> None:
    if request.destination.kind is SelectorKind.MANAGEMENT and request.policy == AclPolicy.DENY and request.enabled:
        raise ValueError("Refusing a known active management-denial rule")


def build_acl_create(request: AclCreate, snapshot: AclSnapshot, references: AclReferences) -> AclPreview:
    """Build one source-defined create request; never author references or place it implicitly."""
    _scope(_family(request), snapshot, references)
    payload = _common_create_fields(request, snapshot)
    extra, used, direction, paired = _creation_fields(request, snapshot, references)
    payload.update(extra)
    used.extend(_match(request.source, request.destination, payload["protocols"], snapshot, references, direction))
    _reject_management_deny(request)
    encoded = _encode(payload)
    return AclPreview("create", snapshot, None, (AclHandoff("post", _ENDPOINT, encoded),), encoded,
                      _reference_stamp(used, references), expected_new_rules=2 if paired else 1)


def _target(identity: AclIdentity, snapshot: AclSnapshot) -> dict:
    _safe_id(identity.id)
    if not isinstance(identity.family, AclFamily) or identity.family is not snapshot.family:
        raise ValueError("ACL identity belongs to another family")
    matches = [rule.raw_data for rule in snapshot.rules if rule.id == identity.id]
    if len(matches) != 1:
        raise ValueError("Bound ACL ID is missing or ambiguous; no name fallback was attempted")
    data = matches[0]
    _resource_allowed(data.get("resource", -1))
    return data


def _updated_common(request, data: dict) -> dict:
    return {
        "name": data["name"] if request.name is None else request.name,
        "policy": data["policy"] if request.policy is None else request.policy,
        "protocols": data["protocols"] if request.protocols is None else request.protocols,
        "source": AclSelector(SelectorKind(data["sourceType"]), data["sourceIds"]) if request.source is None else request.source,
        "destination": AclSelector(SelectorKind(data["destinationType"]), data["destinationIds"])
        if request.destination is None else request.destination,
        "enabled": data["status"] if request.enabled is None else request.enabled,
    }


def _require_editable_fields(data: dict, allowed: frozenset[str]) -> None:
    if data.keys() - allowed - _RULE_METADATA:
        raise ValueError("Unrecognised ACL fields cannot be safely preserved by this write profile")


def _observed_ether_type(data: dict) -> EtherType:
    value = data.get("etherType")
    if value is None:
        return EtherType()
    if not isinstance(value, dict):
        raise TypeError("Malformed saved EtherType condition")
    if value.keys() - {"enable", "value"}:
        raise ValueError("Unrecognised nested EtherType fields")
    return EtherType(value["enable"], value.get("value"))


def _updated_switch(request: SwitchAclUpdate, data: dict) -> SwitchAclCreate:
    binding = observed_switch_binding(data)
    if request.binding is not None:
        if not isinstance(request.binding, (AllPortsBinding, CustomPortsBinding, VlanBinding)):
            raise TypeError("Expected a typed switch binding replacement")
        if request.binding.mode != binding.mode:
            raise ValueError("Binding mode is fixed when editing, matching the controller UI; delete/recreate was not attempted")
        binding = request.binding
    ether_type = _observed_ether_type(data)
    return SwitchAclCreate(**_updated_common(request, data), binding=binding,
                           ether_type=ether_type if request.ether_type is None else request.ether_type,
                           schedule_id=data.get("timeRangeId") if request.schedule_id is None else request.schedule_id)


def _observed_direction(value) -> GatewayDirection:
    if not isinstance(value, dict):
        raise TypeError("Missing or malformed saved gateway direction")
    if value.keys() - {"lanToLan", "lanToWan", "wanInIds", "vpnInIds"}:
        raise ValueError("Unrecognised nested gateway directions")
    return GatewayDirection(value.get("lanToLan", False), value.get("lanToWan", False),
                            value.get("wanInIds", ()), value.get("vpnInIds", ()))


def _observed_states(value) -> GatewayStates | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise TypeError("Malformed saved gateway states")
    if value.keys() - {"new", "established", "invalid", "related"}:
        raise ValueError("Unrecognised nested gateway states")
    return GatewayStates(**value)


def _updated_gateway(request: GatewayAclUpdate, data: dict) -> GatewayAclCreate:
    direction = _observed_direction(data.get("direction"))
    observed_states = _observed_states(data.get("states"))
    state_mode = data.get("stateMode", 0) if request.state_mode is None else request.state_mode
    states = request.states if request.states is not None else observed_states if state_mode == 1 else None
    return GatewayAclCreate(**_updated_common(request, data),
                            direction=direction if request.direction is None else request.direction,
                            state_mode=state_mode, states=states,
                            schedule_id=data.get("timeRangeId") if request.schedule_id is None else request.schedule_id,
                            syslog=data.get("syslog", False) if request.syslog is None else request.syslog,
                            ipsec=data.get("ipSec") if request.ipsec is None else request.ipsec)


def _update_family(request: AclUpdate) -> AclFamily:
    if isinstance(request, GatewayAclUpdate):
        return AclFamily.GATEWAY
    if isinstance(request, SwitchAclUpdate):
        return AclFamily.SWITCH
    if isinstance(request, EapAclUpdate):
        return AclFamily.EAP
    raise TypeError("Expected a family-specific typed ACL update")


def _complete_update(request: AclUpdate, data: dict, capabilities: dict) -> AclCreate:
    if isinstance(request, GatewayAclUpdate):
        _require_editable_fields(data, _COMMON_FIELDS | _GATEWAY_FIELDS)
        data = dict(data)
        # Legacy profiles omit these non-editable fields in both saved and writable DTOs.
        if capabilities.get("supportVpn") is False:
            data.setdefault("direction", {"lanToWan": True})
        if capabilities.get("aclDisable") is False:
            data.setdefault("status", True)
        return _updated_gateway(request, data)
    if isinstance(request, SwitchAclUpdate):
        _require_editable_fields(data, _COMMON_FIELDS | _SWITCH_FIELDS)
        return _updated_switch(request, data)
    _require_editable_fields(data, _COMMON_FIELDS)
    return EapAclCreate(**_updated_common(request, data))


def _switch_dto_placeholders(configuration: dict) -> None:
    """The shared response DTO has gateway-only fields which the switch editor removes."""
    direction = configuration.get("direction")
    if direction is not None:
        observed = _observed_direction(direction)
        _boolean(observed.lan_to_lan)
        _boolean(observed.lan_to_wan)
        if observed.wan_in_ids or observed.vpn_in_ids:
            raise ValueError("Unrecognised gateway reference scope in a switch ACL response")
    configuration.pop("direction", None)
    if configuration.get("syslog") is not None and configuration["syslog"] is not False:
        raise ValueError("Unrecognised active switch syslog condition")
    configuration.pop("syslog", None)


def _acl_allocation_metadata(configuration: dict) -> None:
    """Remove only the observed hardware allocation and inert response fields."""
    entry_id = configuration.get("entryId")
    if type(entry_id) is int and entry_id >= 0:
        configuration.pop("entryId")
    if configuration.get("existSyslog") is False:
        configuration.pop("existSyslog")
    if configuration.get("customAclDevices") == []:
        configuration.pop("customAclDevices")


def comparable_acl_configuration(data: dict, family: AclFamily) -> dict:
    """Known UI/DTO normalization only; unknown fields remain for write-profile rejection."""
    configuration = {key: value for key, value in data.items() if key not in _RULE_METADATA}
    if family is AclFamily.GATEWAY:
        _acl_allocation_metadata(configuration)
        if configuration.get("customAclPorts") == []:
            configuration.pop("customAclPorts")
    elif family is AclFamily.SWITCH:
        _switch_dto_placeholders(configuration)
        binding = observed_switch_binding(configuration)
        if binding.mode in {0, 2}:
            _acl_allocation_metadata(configuration)
        ether_type = _observed_ether_type(configuration)
        if not _boolean(ether_type.enabled):
            configuration["etherType"] = {"enable": False}
        if binding.mode in {0, 1}:
            configuration.pop("networkId", None)
            configuration.pop("bindingBridgeVlan", None)
        if binding.mode != 1:
            configuration["customAclPorts"] = []
        if binding.mode != 3:
            configuration["customAclOsws"] = []
            configuration["customAclStacks"] = []
    return configuration


def build_acl_update(identity: AclIdentity, request: AclUpdate, snapshot: AclSnapshot,
                     references: AclReferences) -> AclPreview:
    """Rebuild the supported complete rule from explicit partial-update values."""
    _scope(_update_family(request), snapshot, references)
    data = _target(identity, snapshot)
    configuration = comparable_acl_configuration(data, snapshot.family)
    complete = _complete_update(request, configuration, snapshot.capabilities)
    payload = _common_create_fields(complete, snapshot, exclude_id=identity.id)
    extra, used, direction, _ = _creation_fields(complete, snapshot, references, rule_id=identity.id, previous=data)
    extra.pop("biDirectional", None)
    payload.update(extra)
    used.extend(_match(complete.source, complete.destination, payload["protocols"], snapshot, references, direction))
    _reject_management_deny(complete)
    encoded = _encode(payload)
    no_op = payload == configuration
    handoffs = () if no_op else (AclHandoff("put", f"{_ENDPOINT}/{identity.id}", encoded),)
    return AclPreview("update", snapshot, identity, handoffs, encoded, _reference_stamp(used, references), no_op=no_op)


def build_acl_delete(identity: AclIdentity, snapshot: AclSnapshot, references: AclReferences) -> AclPreview:
    """Delete only the bound rule; never detach consumers or cascade to references."""
    _scope(identity.family, snapshot, references)
    data = _target(identity, snapshot)
    fields = {AclFamily.GATEWAY: _COMMON_FIELDS | _GATEWAY_FIELDS,
              AclFamily.SWITCH: _COMMON_FIELDS | _SWITCH_FIELDS, AclFamily.EAP: _COMMON_FIELDS}
    _require_editable_fields(comparable_acl_configuration(data, identity.family), fields[identity.family])
    return AclPreview("delete", snapshot, identity, (AclHandoff("delete", f"{_ENDPOINT}/{identity.id}", None),),
                      None, _reference_stamp([], references))


def _ordered_rules(snapshot: AclSnapshot):
    rules = list(snapshot.rules)
    identities = [_safe_id(rule.id) for rule in rules]
    slots = [rule.index for rule in rules]
    if any(type(slot) is not int or slot < 0 for slot in slots):
        raise ValueError("Malformed ACL priority slots")
    if len(set(identities)) != len(rules) or len(set(slots)) != len(rules):
        raise ValueError("Ambiguous ACL identity/priority chain")
    return sorted(rules, key=lambda rule: rule.index)


def build_acl_move(identity: AclIdentity, anchor: AclIdentity, *, before: bool, snapshot: AclSnapshot) -> AclPreview:
    """Place immediately before/after an anchor in the complete family chain."""
    _boolean(before)
    _resource_allowed(snapshot.capabilities.get("resource", -1))
    target = _target(identity, snapshot)
    _target(anchor, snapshot)
    if identity == anchor:
        raise ValueError("An ACL cannot be its own relative placement anchor")
    rules = _ordered_rules(snapshot)
    original = [rule.id for rule in rules]
    proposed = [value for value in original if value != identity.id]
    position = proposed.index(anchor.id) + (0 if before else 1)
    proposed.insert(position, identity.id)
    indexes = dict(zip(proposed, (rule.index for rule in rules), strict=True))
    for rule in rules:
        if indexes[rule.id] != rule.index:
            _resource_allowed(rule.raw_data.get("resource", -1))
    payload = _encode({"type": int(snapshot.family), "indexes": indexes})
    no_op = original == proposed
    handoffs = () if no_op else (AclHandoff("post", "cmd/acls/modifyIndex", payload),)
    after = _encode({**target, "index": indexes[identity.id]})
    return AclPreview("move", snapshot, identity, handoffs, after, "", no_op=no_op,
                      proposed_chain=tuple(AclIdentity(snapshot.family, value) for value in proposed))
