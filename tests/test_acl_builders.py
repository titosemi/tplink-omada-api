"""Pure ACL request/preview contracts; all state is synthetic."""

from dataclasses import FrozenInstanceError
from typing import Any, cast

import pytest

from tplink_omada_client.acl_models import AclContext, AclFamily, AclReference, AclReferences, AclSnapshot, ReferenceKind, _encode

CONTEXT = AclContext("https://omada.example", "controller-id", "site-id")


def required_payload(value: dict | None) -> dict:
    """Require concrete payloads while retaining tests of intentionally absent fields."""
    assert value is not None
    return value


def snapshot(family, rows=(), **capabilities):
    metadata = {"resource": 0, "aclDisable": True, "supportVpn": True, "supportIpv6": True,
                "supportCountry": True, "supportLanToLan": True, "supportOsgMgtPage": True,
                "supportWireless": True, "wlanId": "wlan-a", "supportSyslog": True,
                "supportNot": True, "supportDomainGroup": True, **capabilities}
    return AclSnapshot.from_data(CONTEXT, AclFamily(family), list(rows), metadata)


def references(family):
    entries = []
    for identity in ("network-a", "network-b"):
        entries.append(AclReference.from_data(CONTEXT, ReferenceKind.NETWORK, identity,
                       {"id": identity, "vlan": 10, "lanNetworkIpv6Config": {"enable": True}}))
    groups = [
        ("ip-a", 0, {"ipList": [{"ip": "192.0.2.0", "mask": 24}]}),
        ("ip-any", 0, {"ipList": [{"ip": "0.0.0.0", "mask": 0}], "buildIn": True}),
        ("port-a", 1, {"portType": 0, "ipList": [{"ip": "192.0.2.0", "mask": 24}], "portList": ["443"]}),
        ("mac-a", 2, {"macAddressList": [{"mac": "00-00-5E-00-53-01"}]}),
        ("ipv6-a", 3, {"ipv6List": [{"ip": "2001:db8::", "prefix": 64}]}),
        ("ipv6-any", 3, {"ipv6List": [{"ip": "::", "prefix": 0}]}),
        ("ipv6-port-a", 4, {"portType": 0, "ipv6List": [{"ip": "2001:db8::", "prefix": 64}], "portList": ["443"]}),
        ("country-a", 5, {"countryList": ["Andorra"]}),
        ("domain-a", 7, {"domainNamePort": [{"address": "example.invalid", "port": ""}]}),
    ]
    for identity, kind, body in groups:
        entries.append(AclReference.from_data(CONTEXT, ReferenceKind.GROUP, identity,
                       {"groupId": identity, "type": kind, **body}, group_type=kind))
    for kind, identity, body in [
        (ReferenceKind.WAN, "wan-a", {"portUuid": "wan-a"}),
        (ReferenceKind.VPN, "vpn-a", {"id": "vpn-a"}),
        (ReferenceKind.SCHEDULE, "time-a", {"id": "time-a"}),
        (ReferenceKind.COUNTRY, "Andorra", {"code": "AD"}),
        (ReferenceKind.SWITCH, "00-00-5E-00-53-01", {"mac": "00-00-5E-00-53-01", "supportIpv6Acl": True,
         "deviceMisc": {"portNum": 4}, "ports": [{"port": n} for n in range(1, 5)], "lags": [{"lagId": 1, "ports": [3, 4]}]}),
    ]:
        entries.append(AclReference.from_data(CONTEXT, kind, identity, body))
    entries.append(AclReference.from_data(CONTEXT, ReferenceKind.SSID, "ssid-a", {"ssidId": "ssid-a"}, wlan_id="wlan-a"))
    entries.append(AclReference.from_data(CONTEXT, ReferenceKind.NETWORK, "bridge-a_20",
                   {"id": "bridge-a_20", "vlan": 20, "lanNetworkIpv6Config": {"enable": True}}))
    entries.append(AclReference.from_data(CONTEXT, ReferenceKind.STACK, "stack-a", {
        "stackId": "stack-a", "masterMac": "00-00-5E-00-53-02", "lags": [{"lagId": 2, "standardPorts": [{"unit": 1, "port": 5}]}],
        "member": [{"mac": "00-00-5E-00-53-02", "unit": 1, "active": True, "supportIpv6Acl": True,
                    "ports": [{"port": n, "standardPort": {"unit": 1, "slot": 0, "port": n}} for n in (5, 6)]}],
    }))
    return AclReferences(CONTEXT, AclFamily(family), tuple(entries),
                         _encode({"gateway_mode": 0, "gateway_available": True, "ip_port_group": True,
                                  "site_category": "pro", "controller_category": "pro", "domain_groups_licensed": True,
                                  "remote_log_enabled": True}))


def match(kind, *identities):
    from tplink_omada_client.acl_models import AclSelector, SelectorKind

    return AclSelector(SelectorKind(kind), identities)


@pytest.mark.parametrize("family", [0, 1, 2])
def test_all_family_create_builders_emit_explicit_scoped_wire_body(family):
    from tplink_omada_client.acl_models import (
        AclPolicy,
        AllPortsBinding,
        EapAclCreate,
        GatewayAclCreate,
        GatewayDirection,
        SwitchAclCreate,
    )
    from tplink_omada_client.acls import build_acl_create

    common = {"name": "synthetic policy", "policy": AclPolicy.DENY, "protocols": (6,),
              "source": match(6, "ipv6-a"), "destination": match(6, "ipv6-any"), "enabled": False}
    if family == 0:
        request = GatewayAclCreate(**common, direction=GatewayDirection(lan_to_wan=True))
    elif family == 1:
        request = SwitchAclCreate(**common, binding=AllPortsBinding())
    else:
        request = EapAclCreate(**common)
    preview = build_acl_create(request, snapshot(family), references(family))
    assert preview.context == CONTEXT
    assert preview.identity is None
    assert required_payload(preview.after)["name"] == "synthetic policy"
    assert required_payload(preview.after)["type"] == family
    assert required_payload(preview.after)["status"] is False
    assert required_payload(preview.after)["policy"] == 0
    assert required_payload(preview.after)["sourceType"] == 6
    assert required_payload(preview.after)["sourceIds"] == ["ipv6-a"]
    assert required_payload(preview.after)["destinationIds"] == ["ipv6-any"]
    assert required_payload(preview.after)["protocols"] == [6]
    assert len(preview.handoffs) == 1
    assert preview.handoffs[0].method == "post"
    assert preview.handoffs[0].endpoint == "setting/firewall/acls"
    assert preview.handoffs[0].payload == preview.after
    if family == 0:
        assert required_payload(preview.after)["direction"] == {"lanToLan": False, "lanToWan": True, "wanInIds": [], "vpnInIds": []}
    elif family == 1:
        assert required_payload(preview.after)["bindingType"] == 0
        assert required_payload(preview.after)["etherType"] == {"enable": False}
    else:
        assert "bindingType" not in required_payload(preview.after)
        assert "direction" not in required_payload(preview.after)


def test_request_and_preview_are_detached_from_mutable_callers():
    from tplink_omada_client.acl_models import AclPolicy, AclSelector, EapAclCreate, SelectorKind
    from tplink_omada_client.acls import build_acl_create

    ids: Any = ["ip-a"]
    protocols: Any = [6]  # Mutable inputs deliberately exercise runtime detachment.
    request = EapAclCreate("synthetic", AclPolicy.PERMIT, protocols, AclSelector(SelectorKind.IP_GROUP, ids), match(1, "ip-any"))
    ids.append("not-a-reference")
    protocols.append(999)
    preview = build_acl_create(request, snapshot(2), references(2))
    required_payload(preview.after)["sourceIds"].append("caller change")
    required_payload(preview.handoffs[0].payload)["status"] = False
    assert required_payload(preview.after)["sourceIds"] == ["ip-a"]
    assert required_payload(preview.after)["protocols"] == [6]
    assert required_payload(preview.after)["status"] is True
    with pytest.raises(FrozenInstanceError):
        cast(Any, request).enabled = False  # Deliberately invalid mutation verifies runtime frozen protection.


def test_cross_kind_reference_does_not_validate_a_selector():
    from tplink_omada_client.acl_models import AclPolicy, EapAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = EapAclCreate("synthetic", AclPolicy.DENY, (6,), match(1, "network-a"), match(1, "ip-any"))
    with pytest.raises(ValueError, match="reference"):
        build_acl_create(request, snapshot(2), references(2))


@pytest.mark.parametrize("protocols", [(), (256, 6), (999,), (True,), (6, 6)])
def test_invalid_protocol_selection_is_not_broadened_to_all(protocols):
    from tplink_omada_client.acl_models import AclPolicy, EapAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = EapAclCreate("synthetic", AclPolicy.DENY, protocols, match(1, "ip-a"), match(1, "ip-any"))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(2), references(2))


def test_family_specific_protocol_options_and_ipv6_capability_are_not_assumed():
    from tplink_omada_client.acl_models import AclPolicy, AllPortsBinding, GatewayAclCreate, GatewayDirection, SwitchAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = SwitchAclCreate("synthetic", AclPolicy.DENY, (51,), match(1, "ip-a"), match(1, "ip-any"), AllPortsBinding())
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(1), references(1))
    request = GatewayAclCreate("synthetic", AclPolicy.DENY, (6,), match(6, "ipv6-a"), match(6, "ipv6-any"),
                               GatewayDirection(lan_to_wan=True))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(0, supportIpv6=False), references(0))


def test_target_resolution_binds_family_and_rejects_ambiguous_names():
    from test_acls import rule

    from tplink_omada_client.acl_models import AclIdentity
    from tplink_omada_client.acls import resolve_acl_target

    state = snapshot(1, [rule(identity="rule-a"), rule(identity="rule-b", index=9)])
    assert resolve_acl_target("rule-a", state) == AclIdentity(AclFamily.SWITCH, "rule-a")
    with pytest.raises(ValueError):
        resolve_acl_target("synthetic rule", state)
    with pytest.raises(ValueError):
        resolve_acl_target("synthetic rule", state, by_id=True)
    with pytest.raises(ValueError):
        resolve_acl_target("rule-a", state, family=AclFamily.EAP)


def test_gateway_country_schedule_state_and_syslog_follow_the_actual_v2_fields():
    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection, GatewayStates
    from tplink_omada_client.acls import build_acl_create

    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (256,), match(8, "Andorra"), match(1, "ip-a"),
                               GatewayDirection(wan_in_ids=("wan-a",)), state_mode=1,
                               states=GatewayStates(new=True, related=True), schedule_id="time-a", syslog=True)
    payload = build_acl_create(request, snapshot(0), references(0)).after
    assert payload is not None
    assert payload["sourceType"] == 8 and payload["sourceIds"] == ["Andorra"]
    assert payload["direction"]["wanInIds"] == ["wan-a"]
    assert payload["states"] == {"new": True, "established": False, "invalid": False, "related": True}
    assert "stateNew" not in payload["states"]
    assert payload["timeRangeId"] == "time-a"
    assert payload["syslog"] is True


def test_bidirectional_create_declares_both_results_without_inventing_an_extra_request():
    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    request = GatewayAclCreate("synthetic", AclPolicy.DENY, (256,), match(0, "network-a"), match(0, "network-b"),
                               GatewayDirection(lan_to_lan=True), bi_directional=True)
    preview = build_acl_create(request, snapshot(0), references(0))
    assert preview.expected_new_rules == 2
    assert len(preview.handoffs) == 1
    assert required_payload(preview.after)["biDirectional"] is True


@pytest.mark.parametrize("direction, source, destination, caps", [
    ({}, (1, "ip-a"), (1, "ip-any"), {}),
    ({"lan_to_lan": True, "lan_to_wan": True}, (0, "network-a"), (0, "network-b"), {}),
    ({"wan_in_ids": ("vpn-a",)}, (1, "ip-a"), (1, "ip-any"), {}),
    ({"lan_to_lan": True}, (0, "network-a"), (0, "network-b"), {"supportLanToLan": False}),
    ({"lan_to_wan": True}, (8, "Andorra"), (1, "ip-any"), {}),
    ({"wan_in_ids": ("wan-a",)}, (1, "ip-a"), (8, "Andorra"), {}),
    ({"wan_in_ids": ("wan-a",)}, (8, "Andorra"), (1, "ip-any"), {"supportCountry": False}),
    ({"lan_to_wan": True}, (6, "ipv6-a"), (1, "ip-any"), {}),
    ({"lan_to_wan": True}, (4, "ssid-a"), (1, "ip-any"), {"wlanId": "another-wlan"}),
    ({"lan_to_lan": True}, (0, "network-a"), (5,), {}),
])
def test_invalid_gateway_combinations_reject_before_producing_a_handoff(direction, source, destination, caps):
    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    request = GatewayAclCreate("synthetic", AclPolicy.DENY, (6,), match(*source), match(*destination), GatewayDirection(**direction))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(0, **caps), references(0))


def test_ethertype_is_arbitrary_only_with_both_mac_selectors():
    from tplink_omada_client.acl_models import AclPolicy, AllPortsBinding, EtherType, SwitchAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = SwitchAclCreate("synthetic", AclPolicy.PERMIT, (256,), match(3, "mac-a"), match(3, "mac-a"),
                              AllPortsBinding(), ether_type=EtherType(True, "0806"), schedule_id="time-a")
    payload = build_acl_create(request, snapshot(1), references(1)).after
    assert payload is not None
    assert payload["etherType"] == {"enable": True, "value": "0806"}
    assert payload["timeRangeId"] == "time-a"
    request = SwitchAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(1, "ip-a"), match(1, "ip-any"),
                              AllPortsBinding(), ether_type=EtherType(True, "0806"))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(1), references(1))


@pytest.mark.parametrize("name, valid", [("😀" * 256, True), ("😀" * 257, False), (" ", False), ("", False)],
                         ids=["512-utf16-units", "514-utf16-units", "blank", "empty"])
def test_name_limit_is_512_utf16_units_without_silent_repair(name, valid):
    from tplink_omada_client.acl_models import AclPolicy, EapAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = EapAclCreate(name, AclPolicy.DENY, (6,), match(1, "ip-a"), match(1, "ip-any"))
    if valid:
        assert required_payload(build_acl_create(request, snapshot(2), references(2)).after)["name"] == name
    else:
        with pytest.raises(ValueError):
            build_acl_create(request, snapshot(2), references(2))


def test_custom_port_lag_and_stack_assignments_keep_their_distinct_wire_identities():
    from tplink_omada_client.acl_models import AclPolicy, CustomPortsBinding, SwitchAclCreate, SwitchPortBinding
    from tplink_omada_client.acls import build_acl_create

    binding = CustomPortsBinding((
        SwitchPortBinding("00-00-5E-00-53-01", port_ids=(1,), lag_ids=(1,)),
        SwitchPortBinding("00-00-5E-00-53-02", lag_ids=(2,), stack_id="stack-a", standard_port_ids=("1/0/6",)),
    ))
    request = SwitchAclCreate("synthetic", AclPolicy.DENY, (6,), match(6, "ipv6-a"), match(6, "ipv6-any"), binding)
    payload = build_acl_create(request, snapshot(1), references(1)).after
    assert payload is not None
    assert payload["bindingType"] == 1
    assert payload["customAclPorts"] == [
        {"mac": "00-00-5E-00-53-01", "customPortIds": [1], "customLagIds": [1]},
        {"mac": "00-00-5E-00-53-02", "customPortIds": [], "customLagIds": [2],
         "stackId": "stack-a", "standardCustomPortIds": ["1/0/6"]},
    ]


@pytest.mark.parametrize("port_ids, lag_ids", [((9,), ()), ((3,), ()), ((True,), ()), ((1, 1), ()), ((), (9,))])
def test_custom_assignment_rejects_unknown_duplicate_and_lag_member_ports(port_ids, lag_ids):
    from tplink_omada_client.acl_models import AclPolicy, CustomPortsBinding, SwitchAclCreate, SwitchPortBinding
    from tplink_omada_client.acls import build_acl_create

    binding = CustomPortsBinding((SwitchPortBinding("00-00-5E-00-53-01", port_ids=port_ids, lag_ids=lag_ids),))
    request = SwitchAclCreate("synthetic", AclPolicy.DENY, (6,), match(1, "ip-a"), match(1, "ip-any"), binding)
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(1), references(1))


@pytest.mark.parametrize("enabled", [True, False])
def test_empty_custom_assignment_is_never_replaced_with_all_ports(enabled):
    from tplink_omada_client.acl_models import AclPolicy, CustomPortsBinding, SwitchAclCreate
    from tplink_omada_client.acls import build_acl_create

    request = SwitchAclCreate("synthetic", AclPolicy.DENY, (6,), match(1, "ip-a"), match(1, "ip-any"),
                              CustomPortsBinding(()), enabled=enabled)
    if enabled:
        with pytest.raises(ValueError):
            build_acl_create(request, snapshot(1), references(1))
    else:
        payload = build_acl_create(request, snapshot(1), references(1)).after
        assert payload is not None
        assert payload["bindingType"] == 1 and payload["customAclPorts"] == []
        assert payload["status"] is False


def test_vlan_binding_uses_selected_network_and_optional_bridge_and_device_scope():
    from tplink_omada_client.acl_models import AclPolicy, SwitchAclCreate, VlanBinding
    from tplink_omada_client.acls import build_acl_create

    for binding, mode, network, bridge in [
        (VlanBinding("network-a"), 2, "network-a", None),
        (VlanBinding("bridge-a", bridge_vlan=20, switches=("00-00-5E-00-53-01",), stacks=("stack-a",)),
         3, "bridge-a", 20),
    ]:
        request = SwitchAclCreate("synthetic", AclPolicy.DENY, (6,), match(1, "ip-a"), match(1, "ip-any"), binding)
        payload = build_acl_create(request, snapshot(1), references(1)).after
        assert payload is not None
        assert payload["bindingType"] == mode
        assert payload["networkId"] == network
        assert payload.get("bindingBridgeVlan") == bridge
        if mode == 3:
            assert payload["customAclOsws"] == ["00-00-5E-00-53-01"]
            assert payload["customAclStacks"] == ["stack-a"]


def test_custom_ipv6_binding_rejects_a_device_without_the_required_firmware_capability():
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, CustomPortsBinding, SwitchAclCreate, SwitchPortBinding
    from tplink_omada_client.acls import build_acl_create

    refs = references(1)
    entries = tuple(replace(ref, _data_json=_encode({**ref.data, "supportIpv6Acl": False}))
                    if ref.kind is ReferenceKind.SWITCH else ref for ref in refs.entries)
    refs = replace(refs, entries=entries)
    request = SwitchAclCreate("synthetic", AclPolicy.DENY, (6,), match(6, "ipv6-a"), match(6, "ipv6-any"),
                              CustomPortsBinding((SwitchPortBinding("00-00-5E-00-53-01", port_ids=(1,)),)))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(1), refs)


def test_eap_partial_update_value_distinguishes_false_empty_and_omission():
    from tplink_omada_client import acl_models

    request_type = getattr(acl_models, "EapAclUpdate", None)
    assert request_type is not None, "The typed partial-update API is missing"
    protocols = [6]
    request = request_type(enabled=False, protocols=protocols)
    protocols.append(17)
    assert request.enabled is False and request.name is None and request.policy is None
    assert request.protocols == (6,)
    assert request_type(protocols=()).protocols == ()
    with pytest.raises(FrozenInstanceError):
        cast(Any, request).enabled = True  # Deliberately invalid mutation verifies runtime frozen protection.


def eap_row(**changes):
    return {"id": "eap-a", "type": 2, "siteId": CONTEXT.site_id, "resource": 0, "index": 7,
            "name": "synthetic", "status": True, "policy": 1, "protocols": [6],
            "sourceType": 1, "sourceIds": ["ip-a"], "destinationType": 1, "destinationIds": ["ip-any"], **changes}


def test_eap_update_preserves_match_while_disabling_and_excludes_readonly_metadata():
    from tplink_omada_client import acls
    from tplink_omada_client.acl_models import AclIdentity, EapAclUpdate

    builder = acls.build_acl_update
    assert callable(builder), "The pure partial-update operation is missing"
    original = eap_row()
    state = snapshot(2, [original])
    preview = builder(AclIdentity(AclFamily.EAP, "eap-a"), EapAclUpdate(enabled=False), state, references(2))
    expected = {key: value for key, value in original.items() if key not in {"id", "siteId", "resource", "index"}}
    expected["status"] = False
    assert preview.after == expected
    assert preview.before == original
    assert preview.handoffs[0].method == "put"
    assert preview.handoffs[0].endpoint == "setting/firewall/acls/eap-a"
    assert preview.handoffs[0].payload == expected
    assert preview.no_op is False
    required_payload(preview.after)["sourceIds"].clear()
    assert preview.before == original and state.rules[0].enabled is True


@pytest.mark.parametrize("unknown", [{"enabled": True}, False, 0], ids=["active-unknown-condition", "unknown-false", "unknown-zero"])
def test_unrecognised_non_neutral_field_blocks_write(unknown):
    from tplink_omada_client.acl_models import AclIdentity, EapAclUpdate
    from tplink_omada_client.acls import build_acl_update

    # Unknown zero/false cannot be presumed inactive: enum zero can be an active mode.
    state = snapshot(2, [eap_row(futureCondition=unknown)])
    with pytest.raises(ValueError, match="[Uu]nrecognised"):
        build_acl_update(AclIdentity(AclFamily.EAP, "eap-a"), EapAclUpdate(name="renamed"), state, references(2))


def test_eap_unchanged_update_proposes_no_handoff_but_retains_the_bound_preimage():
    from tplink_omada_client.acl_models import AclIdentity, EapAclUpdate
    from tplink_omada_client.acls import build_acl_update

    original = eap_row(status=False)
    preview = build_acl_update(AclIdentity(AclFamily.EAP, "eap-a"), EapAclUpdate(enabled=False),
                               snapshot(2, [original]), references(2))
    assert preview.no_op is True
    assert preview.handoffs == ()
    assert preview.before == original


def test_empty_or_false_is_not_omission():
    from tplink_omada_client.acl_models import AclIdentity, EapAclUpdate
    from tplink_omada_client.acls import build_acl_update

    with pytest.raises(ValueError):
        build_acl_update(AclIdentity(AclFamily.EAP, "eap-a"), EapAclUpdate(protocols=()),
                         snapshot(2, [eap_row()]), references(2))


@pytest.mark.parametrize("name", ["GatewayAclUpdate", "SwitchAclUpdate"])
def test_remaining_update_values_are_partial_frozen_and_have_no_paired_create_flag(name):
    from tplink_omada_client import acl_models

    request_type = getattr(acl_models, name, None)
    assert request_type is not None, "Family-specific update type is missing"
    request = request_type(enabled=False, schedule_id="")
    assert request.enabled is False and request.schedule_id == ""
    assert request.name is None and request.source is None
    assert not hasattr(request, "bi_directional")
    with pytest.raises(FrozenInstanceError):
        cast(Any, request).enabled = True  # Deliberately invalid mutation verifies runtime frozen protection.


def switch_row(**changes):
    return {**eap_row(), "id": "switch-a", "type": 1, "bindingType": 1,
            "customAclPorts": [{"mac": "00-00-5E-00-53-01", "customPortIds": [1], "customLagIds": []}],
            "customAclOsws": [], "customAclStacks": [], "etherType": {"enable": True, "value": "0800"},
            "timeRangeId": "time-a", **changes}


def test_switch_edit_preserves_binding_schedule_and_nested_ethertype_when_disabling():
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate
    from tplink_omada_client.acls import build_acl_update

    original = switch_row()
    preview = build_acl_update(AclIdentity(AclFamily.SWITCH, "switch-a"), SwitchAclUpdate(enabled=False),
                               snapshot(1, [original]), references(1))
    expected = {key: value for key, value in original.items() if key not in {"id", "index", "siteId", "resource"}}
    expected["status"] = False
    assert preview.after == expected
    assert preview.before == original
    assert preview.handoffs[0].payload == expected
    assert "biDirectional" not in expected


def test_switch_vlan_edit_preserves_policy_with_legacy_readback_fields():
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate
    from tplink_omada_client.acls import build_acl_update

    legacy = switch_row(bindingType=2, networkId="network-a", customAclPorts=[],
                        sourceType=0, sourceIds=["network-a"], destinationType=0,
                        destinationIds=["network-b", "bridge-a_20"], etherType={"enable": False},
                        entryId=1874545144, customAclDevices=[], existSyslog=False)
    identity = AclIdentity(AclFamily.SWITCH, "switch-a")
    request = SwitchAclUpdate(destination=match(0, "network-b"))

    preview = build_acl_update(identity, request, snapshot(1, [legacy]), references(1))
    payload = required_payload(preview.after)
    assert payload["destinationIds"] == ["network-b"]
    assert payload["bindingType"] == 2 and payload["networkId"] == "network-a"
    assert payload["sourceIds"] == ["network-a"]
    assert {"entryId", "customAclDevices", "existSyslog"}.isdisjoint(payload)
    assert preview.before == legacy
    repeat = build_acl_update(identity, request, snapshot(1, [{**legacy, "destinationIds": ["network-b"]}]),
                              references(1))
    assert repeat.no_op


@pytest.mark.parametrize("extra", [
    {"entryId": True},
    {"existSyslog": True},
    {"customAclDevices": ["assumed-device"]},
])
def test_unrecognised_legacy_switch_fields_still_reject_updates(extra):
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate
    from tplink_omada_client.acls import build_acl_update

    observed = switch_row(bindingType=2, networkId="network-a", customAclPorts=[], **extra)
    with pytest.raises(ValueError, match="Unrecognised ACL fields"):
        build_acl_update(AclIdentity(AclFamily.SWITCH, "switch-a"), SwitchAclUpdate(enabled=False),
                         snapshot(1, [observed]), references(1))


def test_switch_edit_never_changes_attachment_mode():
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate, VlanBinding
    from tplink_omada_client.acls import build_acl_update

    with pytest.raises(ValueError, match="[Bb]inding mode"):
        build_acl_update(AclIdentity(AclFamily.SWITCH, "switch-a"), SwitchAclUpdate(binding=VlanBinding("network-a")),
                         snapshot(1, [switch_row()]), references(1))


@pytest.mark.parametrize("mode", [0, 2, 3])
def test_switch_edit_supports_other_modes_without_changing_the_saved_mode(mode):
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate, VlanBinding
    from tplink_omada_client.acls import build_acl_update

    selected = ("00-00-5E-00-53-01",) if mode == 3 else None
    original = switch_row(bindingType=mode, customAclPorts=[], customAclOsws=list(selected or ()))
    if mode in {2, 3}:
        original["networkId"] = "network-a"
    request = SwitchAclUpdate(enabled=False, binding=VlanBinding("network-b", switches=selected) if mode else None)
    preview = build_acl_update(AclIdentity(AclFamily.SWITCH, "switch-a"), request,
                               snapshot(1, [original]), references(1))
    assert required_payload(preview.after)["bindingType"] == mode
    assert required_payload(preview.after)["status"] is False
    if mode:
        assert required_payload(preview.after)["networkId"] == "network-b"
    assert preview.before == original


def gateway_row(**changes):
    return {**eap_row(), "id": "gateway-a", "type": 0,
            "direction": {"lanToLan": False, "lanToWan": True, "wanInIds": [], "vpnInIds": []},
            "stateMode": 1, "states": {"new": True, "established": True, "invalid": False, "related": False},
            "timeRangeId": "time-a", "syslog": True, **changes}


def test_gateway_edit_preserves_all_supported_nested_conditions():
    from tplink_omada_client.acl_models import AclIdentity, GatewayAclUpdate
    from tplink_omada_client.acls import build_acl_update

    original = gateway_row()
    preview = build_acl_update(AclIdentity(AclFamily.GATEWAY, "gateway-a"), GatewayAclUpdate(name="renamed"),
                               snapshot(0, [original]), references(0))
    expected = {key: value for key, value in original.items() if key not in {"id", "index", "resource", "siteId"}}
    expected["name"] = "renamed"
    assert preview.after == expected
    assert preview.before == original
    assert preview.handoffs[0].payload == expected


@pytest.mark.parametrize("ports", [[], [{"mac": "unknown-device"}]])
def test_gateway_edit_accepts_only_inert_attachment_placeholders(ports):
    from tplink_omada_client.acl_models import AclIdentity, GatewayAclUpdate
    from tplink_omada_client.acls import build_acl_update

    observed = gateway_row(entryId=210858290, existSyslog=False, customAclDevices=[], customAclPorts=ports)
    identity = AclIdentity(AclFamily.GATEWAY, "gateway-a")
    request = GatewayAclUpdate(name="renamed")
    if ports:
        with pytest.raises(ValueError, match="Unrecognised ACL fields"):
            build_acl_update(identity, request, snapshot(0, [observed]), references(0))
    else:
        preview = build_acl_update(identity, request, snapshot(0, [observed]), references(0))
        assert preview.before == observed
        assert {"entryId", "customAclDevices", "customAclPorts", "existSyslog"}.isdisjoint(
            required_payload(preview.after)
        )


def test_gateway_explicit_auto_and_schedule_clear_do_not_preserve_manual_conditions():
    from tplink_omada_client.acl_models import AclIdentity, GatewayAclUpdate
    from tplink_omada_client.acls import build_acl_update

    request = GatewayAclUpdate(state_mode=0, schedule_id="", syslog=False, enabled=False)
    preview = build_acl_update(AclIdentity(AclFamily.GATEWAY, "gateway-a"), request,
                               snapshot(0, [gateway_row()]), references(0))
    assert required_payload(preview.after)["status"] is False and required_payload(preview.after)["syslog"] is False
    assert required_payload(preview.after)["stateMode"] == 0
    assert "states" not in required_payload(preview.after) and "timeRangeId" not in required_payload(preview.after)


def test_gateway_direction_change_revalidates_selectors():
    from tplink_omada_client.acl_models import AclIdentity, GatewayAclUpdate, GatewayDirection
    from tplink_omada_client.acls import build_acl_update

    with pytest.raises(ValueError):
        build_acl_update(AclIdentity(AclFamily.GATEWAY, "gateway-a"),
                         GatewayAclUpdate(direction=GatewayDirection(lan_to_lan=True)),
                         snapshot(0, [gateway_row()]), references(0))


def test_existing_management_allow_cannot_be_edited_into_an_active_management_deny():
    from tplink_omada_client.acl_models import AclIdentity, AclPolicy, GatewayAclUpdate
    from tplink_omada_client.acls import build_acl_update

    original = gateway_row(sourceType=0, sourceIds=["network-a"], destinationType=5, destinationIds=[],
                           direction={"lanToLan": True, "lanToWan": False, "wanInIds": [], "vpnInIds": []})
    with pytest.raises(ValueError, match="management"):
        build_acl_update(AclIdentity(AclFamily.GATEWAY, "gateway-a"), GatewayAclUpdate(policy=AclPolicy.DENY),
                         snapshot(0, [original]), references(0))


@pytest.mark.parametrize("family", [0, 1, 2])
def test_delete_preview_binds_exact_family_and_id_and_has_no_payload(family):
    from tplink_omada_client import acls
    from tplink_omada_client.acl_models import AclIdentity

    builder = acls.build_acl_delete
    assert callable(builder), "Family-scoped delete preview is missing"
    row = [gateway_row, switch_row, eap_row][family]()
    identity = AclIdentity(AclFamily(family), row["id"])
    preview = builder(identity, snapshot(family, [row]), references(family))
    assert preview.operation == "delete" and preview.identity == identity
    assert preview.before == row and preview.after is None
    assert preview.handoffs[0].method == "delete"
    assert preview.handoffs[0].endpoint == f"setting/firewall/acls/{row['id']}"
    assert preview.handoffs[0].payload is None


def test_gateway_incoming_network_selector_remains_available_like_the_current_editor():
    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(0, "network-a"), match(1, "ip-any"),
                               GatewayDirection(wan_in_ids=("wan-a",)))
    preview = build_acl_create(request, snapshot(0), references(0))
    assert required_payload(preview.after)["sourceType"] == 0


def test_gateway_lan_to_lan_does_not_accept_overlapping_positive_networks():
    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(0, "network-a"), match(0, "network-a"),
                               GatewayDirection(lan_to_lan=True))
    with pytest.raises(ValueError, match="[Nn]etwork"):
        build_acl_create(request, snapshot(0), references(0))


@pytest.mark.parametrize("as_source", [False, True])
def test_lan_to_lan_ip_port_group_requires_the_new_gateway_capability(as_source):
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    source, destination = match(0, "network-a"), match(2, "port-a")
    if as_source:
        source, destination = destination, source
    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), source, destination,
                               GatewayDirection(lan_to_lan=True))
    refs = references(0)
    with pytest.raises(ValueError, match="ACL selector is not supported"):
        build_acl_create(request, snapshot(0), refs)

    refs = replace(refs, _metadata_json=_encode({**refs.metadata, "lan_to_lan_ip_port_group": True}))
    preview = build_acl_create(request, snapshot(0), refs)
    payload = required_payload(preview.after)
    assert payload["sourceType"] == source.kind and payload["sourceIds"] == list(source.ids)
    assert payload["destinationType"] == destination.kind and payload["destinationIds"] == list(destination.ids)
    assert payload["direction"]["lanToLan"] is True


def test_gateway_port_group_capability_is_checked_even_when_the_reference_exists():
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    refs = references(0)
    refs = replace(refs, _metadata_json=_encode({**refs.metadata, "ip_port_group": False}))
    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(2, "port-a"), match(1, "ip-any"),
                               GatewayDirection(lan_to_wan=True))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(0), refs)


def test_false_port_mode_is_not_coerced_to_the_range_mode_zero():
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, EapAclCreate
    from tplink_omada_client.acls import build_acl_create

    refs = references(2)
    entries = tuple(replace(ref, _data_json=_encode({**ref.data, "portType": False}))
                    if ref.kind is ReferenceKind.GROUP and ref.group_type == 1 else ref for ref in refs.entries)
    refs = replace(refs, entries=entries)
    request = EapAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(2, "port-a"), match(1, "ip-any"))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(2), refs)


@pytest.mark.parametrize("direction, syslog", [(None, None),
    ({"lanToLan": False, "lanToWan": True, "wanInIds": [], "vpnInIds": []}, False)])
def test_switch_observed_dto_placeholders_do_not_turn_a_noop_into_a_write(direction, syslog):
    from tplink_omada_client.acl_models import AclIdentity, SwitchAclUpdate
    from tplink_omada_client.acls import build_acl_update

    # Schema-only equivalent of the current controller's generic ACL DTO, not a private inventory.
    original = switch_row(bindingType=0, customAclPorts=[], etherType=None,
                          networkId=None, direction=direction, syslog=syslog)
    for key in ("customAclOsws", "customAclStacks", "timeRangeId"):
        original.pop(key)
    preview = build_acl_update(AclIdentity(AclFamily.SWITCH, "switch-a"), SwitchAclUpdate(),
                               snapshot(1, [original]), references(1))
    assert preview.no_op and preview.handoffs == ()
    assert preview.before == original


def test_gateway_country_licensing_uses_controller_category_not_the_site_label():
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    refs = references(0)
    refs = replace(refs, _metadata_json=_encode({**refs.metadata, "controller_category": "lite", "site_category": "advanced"}))
    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(8, "Andorra"), match(1, "ip-any"),
                               GatewayDirection(wan_in_ids=("wan-a",)))
    with pytest.raises(ValueError):
        build_acl_create(request, snapshot(0), refs)


@pytest.mark.parametrize("licensed", [True, False])
def test_gateway_domain_selection_requires_the_evidenced_controller_and_site_licence(licensed):
    from dataclasses import replace

    from tplink_omada_client.acl_models import AclPolicy, GatewayAclCreate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create

    refs = references(0)
    # A cloud Pro controller need not have the standalone mix-mode site label.
    refs = replace(refs, _metadata_json=_encode({**refs.metadata, "domain_groups_licensed": licensed,
                                                "site_category": "advanced" if licensed else "pro"}))
    request = GatewayAclCreate("synthetic", AclPolicy.PERMIT, (6,), match(1, "ip-a"), match(10, "domain-a"),
                               GatewayDirection(lan_to_wan=True))
    if licensed:
        assert required_payload(build_acl_create(request, snapshot(0), refs).after)["destinationType"] == 10
    else:
        with pytest.raises(ValueError):
            build_acl_create(request, snapshot(0), refs)


@pytest.mark.parametrize('support_vpn,acl_disable', [(False, True), (True, False), (False, False)])
def test_gateway_rename_round_trips_capability_omitted_fields(support_vpn, acl_disable):
    """A supported create payload must remain editable when saved without optional DTO fields."""
    from tplink_omada_client.acl_models import AclIdentity, AclPolicy, GatewayAclCreate, GatewayAclUpdate, GatewayDirection
    from tplink_omada_client.acls import build_acl_create, build_acl_update

    refs = references(0)
    state = snapshot(0, supportVpn=support_vpn, aclDisable=acl_disable)
    request = GatewayAclCreate('legacy rule', AclPolicy.PERMIT, (6,), match(1, 'ip-a'), match(1, 'ip-any'),
                               direction=GatewayDirection(lan_to_wan=True))
    created = required_payload(build_acl_create(request, state, refs).after)
    saved = dict(created, id='legacy-rule', index=0)
    state = snapshot(0, [saved], supportVpn=support_vpn, aclDisable=acl_disable)
    edited = required_payload(build_acl_update(AclIdentity(AclFamily.GATEWAY, 'legacy-rule'),
                                             GatewayAclUpdate(name='renamed'), state, refs).after)
    assert edited == dict(created, name='renamed')
    noop = build_acl_update(AclIdentity(AclFamily.GATEWAY, 'legacy-rule'), GatewayAclUpdate(), state, refs)
    assert noop.no_op


def test_switch_all_ports_delete_accepts_only_inert_allocation_fields():
    from tplink_omada_client.acl_models import AclIdentity
    from tplink_omada_client.acls import build_acl_delete

    identity = AclIdentity(AclFamily.SWITCH, "switch-a")
    observed = switch_row(bindingType=0, entryId=1784572386, customAclDevices=[], existSyslog=False)
    preview = build_acl_delete(identity, snapshot(1, [observed]), references(1))
    assert preview.before == observed
    assert [(handoff.method, handoff.endpoint) for handoff in preview.handoffs] == [
        ("delete", "setting/firewall/acls/switch-a")
    ]
    with pytest.raises(ValueError, match="Unrecognised ACL fields"):
        build_acl_delete(identity, snapshot(1, [{**observed, "customAclDevices": ["other"]}]), references(1))
