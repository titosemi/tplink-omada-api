"""Pure switch ACL attachment validation; no device/network resources are changed."""

from .acl_models import (
    AclReferences,
    AllPortsBinding,
    CustomPortsBinding,
    ReferenceKind,
    SwitchBinding,
    SwitchPortBinding,
    VlanBinding,
)


def _integer_ids(values, *, zero_allowed=False) -> list[int]:
    if any(type(value) is not int or value < (0 if zero_allowed else 1) for value in values):
        raise ValueError("Port/LAG selections require literal nonnegative integer IDs")
    if len(set(values)) != len(values):
        raise ValueError("Duplicate port/LAG selections")
    return list(values)


def _dicts(value) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise TypeError("Incomplete switch attachment reference schema")
    return value


def _eligible(data: dict, modern: bool, rule_id: str | None, site_id: str) -> None:
    if data.get("siteId", site_id) != site_id:
        raise ValueError("Selected switch/stack member belongs to another site")
    if modern and data.get("supportIpv6Acl") is not True:
        raise ValueError("Selected device does not advertise the required IPv6/masked-port ACL support")
    occupied = data.get("oldFirmwareUsed")
    if occupied and occupied != rule_id:
        raise ValueError("Switch firmware allocation belongs to another ACL rule")


def _lag_lookup(data: dict) -> dict[int, dict]:
    result = {}
    for lag in _dicts(data.get("lags")):
        identity = lag.get("lagId")
        if type(identity) is not int or identity < 0 or identity in result:
            raise ValueError("Unrecognised or duplicate switch LAG reference")
        result[identity] = lag
    return result


def _internal_ports(data: dict) -> set[int]:
    groups = data.get("stackPorts")
    if groups is None:
        return set()
    result = set()
    for group in _dicts(groups):
        result.update(_integer_ids([port.get("port") for port in _dicts(group.get("ports"))]))
    return result


def _ordinary_assignment(entry: SwitchPortBinding, references, modern, rule_id):
    if entry.standard_port_ids:
        raise ValueError("Standard stack port IDs require an explicit stack identity")
    reference = references.find(ReferenceKind.SWITCH, entry.mac)
    data = reference.data
    _eligible(data, modern, rule_id, references.context.site_id)
    if data.get("stackId"):
        raise ValueError("A stack member cannot be attached as a standalone switch")
    ports, lags = _integer_ids(entry.port_ids), _integer_ids(entry.lag_ids, zero_allowed=True)
    available = {port["port"] for port in _dicts(data.get("ports")) if type(port.get("port")) is int}
    lag_map = _lag_lookup(data)
    occupied = set()
    for lag in lag_map.values():
        occupied.update(_integer_ids(lag.get("ports", ())))
    if not set(ports) <= available - occupied - _internal_ports(data) or not set(lags) <= lag_map.keys():
        raise ValueError("Unknown switch port/LAG, internal stack port or ordinary port already in a LAG")
    return {"mac": entry.mac, "customPortIds": ports, "customLagIds": lags}, reference


def _standard_port(port: dict) -> str:
    standard = port.get("standardPort")
    if not isinstance(standard, dict):
        raise TypeError("Missing standard stack-port identity")
    unit, slot, number = (standard.get(key) for key in ("unit", "slot", "port"))
    if type(unit) is not int or type(slot) is not int or type(number) is not int:
        raise TypeError("Standard stack-port components require integers")
    if unit < 1 or slot < 0 or number < 1:
        raise ValueError("Unrecognised standard stack-port identity")
    return f"{unit}/{slot}/{number}"


def _previous_standard_ports(previous: dict | None, stack_id: str, mac: str) -> set[str]:
    if previous is None:
        return set()
    return {value for entry in previous.get("customAclPorts", ()) if entry.get("stackId") == stack_id and entry.get("mac") == mac
            for value in entry.get("standardCustomPortIds", ())}


def _stack_port_choices(stack: dict, modern: bool, rule_id, site_id, previous_ports):
    blocked = {(port.get("unit"), port.get("port")) for lag in _lag_lookup(stack).values()
               for port in _dicts(lag.get("standardPorts"))}
    result = set()
    for member in _dicts(stack.get("member")):
        _eligible(member, modern, rule_id, site_id)
        internal = _internal_ports(member)
        for port in _dicts(member.get("ports")):
            value = _standard_port(port)
            if (member.get("unit"), port.get("port")) in blocked or port.get("port") in internal:
                continue
            if member.get("active") is False and value not in previous_ports:
                continue
            if value in result:
                raise ValueError("Ambiguous standard port identity across stack members")
            result.add(value)
    return result


def _stack_assignment(entry, references, modern, rule_id, previous):
    if entry.port_ids:
        raise ValueError("Stack attachments require standard port IDs, not ordinary numeric port IDs")
    reference = references.find(ReferenceKind.STACK, entry.stack_id)
    data = reference.data
    members = _dicts(data.get("member"))
    if not members or entry.mac != data.get("masterMac"):
        raise ValueError("Stack attachment must use its observed master MAC and nonempty member scope")
    _eligible(members[0], modern, rule_id, references.context.site_id)
    standard = list(entry.standard_port_ids)
    if any(not isinstance(value, str) for value in standard) or len(set(standard)) != len(standard):
        raise ValueError("Invalid or duplicate standard stack port IDs")
    previous_ports = _previous_standard_ports(previous, entry.stack_id, entry.mac)
    choices = _stack_port_choices(data, modern, rule_id, references.context.site_id, previous_ports)
    lags = _integer_ids(entry.lag_ids, zero_allowed=True)
    if not set(standard) <= choices or not set(lags) <= _lag_lookup(data).keys():
        raise ValueError("Unknown, inactive, internal or LAG-member standard stack port/LAG selection")
    return {"mac": entry.mac, "stackId": entry.stack_id, "customPortIds": [],
            "customLagIds": lags, "standardCustomPortIds": standard}, reference


def _custom_binding(binding, references, enabled, modern, rule_id, previous):
    if not binding.ports and enabled:
        raise ValueError("An enabled custom-port ACL requires explicit assigned ports/LAGs")
    payload, used, macs = [], [], set()
    for entry in binding.ports:
        if not isinstance(entry, SwitchPortBinding):
            raise TypeError("Expected typed switch port assignments")
        if entry.mac in macs or not (entry.port_ids or entry.lag_ids or entry.standard_port_ids):
            raise ValueError("Duplicate device or empty device assignment; use an explicit empty binding to clear")
        macs.add(entry.mac)
        if entry.stack_id is not None:
            wire, reference = _stack_assignment(entry, references, modern, rule_id, previous)
        else:
            wire, reference = _ordinary_assignment(entry, references, modern, rule_id)
        payload.append(wire)
        used.append(reference)
    return {"bindingType": 1, "customAclPorts": payload, "customAclOsws": [], "customAclStacks": []}, used


def _selected_devices(identities, kind, references, modern, rule_id):
    if any(not isinstance(value, str) or not value for value in identities) or len(set(identities)) != len(identities):
        raise ValueError("Invalid or duplicate selected switch/stack identities")
    used = []
    for identity in identities:
        reference = references.find(kind, identity)
        data = reference.data
        members = _dicts(data.get("member")) if kind is ReferenceKind.STACK else [data]
        if not members:
            raise ValueError("Selected stack has no observed members")
        for member in members:
            _eligible(member, modern, rule_id, references.context.site_id)
        used.append(reference)
    return used


def _vlan_binding(binding, references, enabled, modern, rule_id):
    if not isinstance(binding.network_id, str) or not binding.network_id or "_" in binding.network_id:
        raise ValueError("VLAN attachment requires a base network ID; pass a bridge VLAN number separately")
    reference_id = binding.network_id
    payload = {"bindingType": binding.mode, "networkId": binding.network_id,
               "customAclPorts": [], "customAclOsws": [], "customAclStacks": []}
    if binding.bridge_vlan is not None:
        if type(binding.bridge_vlan) is not int or binding.bridge_vlan < 1:
            raise ValueError("Bridge VLAN selection requires its observed positive integer VLAN number")
        reference_id = f"{binding.network_id}_{binding.bridge_vlan}"
        payload["bindingBridgeVlan"] = binding.bridge_vlan
    used = [references.find(ReferenceKind.NETWORK, reference_id)]
    if binding.mode == 3:
        switches, stacks = binding.switches or (), binding.stacks
        if not (switches or stacks) and enabled:
            raise ValueError("An enabled selected-device VLAN ACL requires assigned switches/stacks")
        used.extend(_selected_devices(switches, ReferenceKind.SWITCH, references, modern, rule_id))
        used.extend(_selected_devices(stacks, ReferenceKind.STACK, references, modern, rule_id))
        payload["customAclOsws"], payload["customAclStacks"] = list(switches), list(stacks)
    return payload, used


def _observed_port_binding(data: dict) -> SwitchPortBinding:
    allowed = {"mac", "customPortIds", "customLagIds", "stackId", "standardCustomPortIds"}
    if data.keys() - allowed:
        raise ValueError("Unrecognised nested switch attachment fields")
    return SwitchPortBinding(data["mac"], data.get("customPortIds", ()), data.get("customLagIds", ()),
                             data.get("stackId"), data.get("standardCustomPortIds", ()))


def observed_switch_binding(data: dict) -> SwitchBinding:
    """Decode a known observed assignment; never treat missing mode as all ports."""
    mode = data.get("bindingType")
    if type(mode) is not int or mode not in {0, 1, 2, 3}:
        raise ValueError("Unrecognised saved switch binding mode")
    if mode == 0:
        return AllPortsBinding()
    if mode == 1:
        return CustomPortsBinding(tuple(_observed_port_binding(row) for row in _dicts(data.get("customAclPorts", []))))
    network = data.get("networkId")
    if not isinstance(network, str):
        raise TypeError("Missing saved VLAN network reference")
    return VlanBinding(network, bridge_vlan=data.get("bindingBridgeVlan"),
                       switches=tuple(data.get("customAclOsws", ())) if mode == 3 else None,
                       stacks=tuple(data.get("customAclStacks", ())) if mode == 3 else ())


def binding_dependency_data(data: dict) -> dict:
    """Keep attachment eligibility/membership, not counters, uptime or unrelated device secrets."""
    keys = {"mac", "siteId", "stackId", "masterMac", "unit", "active", "supportIpv6Acl", "oldFirmwareUsed"}
    result = {key: value for key, value in data.items() if key in keys}
    if not result.get("oldFirmwareUsed"):
        result.pop("oldFirmwareUsed", None)
    if isinstance(data.get("ports"), list):
        result["ports"] = [{key: value for key, value in port.items() if key in {"port", "standardPort"}}
                           for port in data["ports"]]
    if isinstance(data.get("lags"), list):
        result["lags"] = [{key: value for key, value in lag.items() if key in {"lagId", "ports", "standardPorts"}}
                          for lag in data["lags"]]
    if isinstance(data.get("stackPorts"), list):
        result["stackPorts"] = [{"ports": [{"port": port["port"]} for port in group["ports"]]}
                                for group in data["stackPorts"]]
    if isinstance(data.get("member"), list):
        result["member"] = [binding_dependency_data(member) for member in data["member"]]
    return result


def serialize_switch_binding(binding: SwitchBinding, references: AclReferences, *, enabled: bool, modern: bool,
                             rule_id: str | None = None, previous: dict | None = None):
    """Build only a saved rule-owned attachment; never create VLANs or configure ports."""
    if isinstance(binding, AllPortsBinding):
        return {"bindingType": 0, "customAclPorts": [], "customAclOsws": [], "customAclStacks": []}, []
    if isinstance(binding, CustomPortsBinding):
        return _custom_binding(binding, references, enabled, modern, rule_id, previous)
    if isinstance(binding, VlanBinding):
        return _vlan_binding(binding, references, enabled, modern, rule_id)
    raise TypeError("Expected a supported typed switch ACL binding")
