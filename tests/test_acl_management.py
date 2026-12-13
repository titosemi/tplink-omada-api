"""Offline ACL lifecycle exercised through the real authenticated request wrapper."""

import asyncio
import time
from collections.abc import Callable
from copy import deepcopy
from typing import cast
from urllib.parse import urlsplit

import pytest
from aiohttp import ClientSession
from test_omadaapiconnection import FakeCookieJar, FakeResponse

from tplink_omada_client.acl_models import AclFamily, AclIdentity, AclPolicy, AclSelector, EapAclCreate, SelectorKind
from tplink_omada_client.omadaapiconnection import OmadaApiConnection
from tplink_omada_client.omadasiteclient import OmadaSiteClient


class AclSession:
    """Owned synthetic controller state; an unrecognised route fails rather than reaching a network."""

    def __init__(self):
        self.cookie_jar = FakeCookieJar()
        self.requests = []
        self.rules = []
        self.after_write: Callable[[AclSession], None] | None = None
        self.before_write: Callable[[], FakeResponse] | None = None

    def reference_result(self, path):
        responses = {
            "/api/info": {"controllerVer": "5.15.8.12", "omadacId": "controller-id", "omadacCategory": "advanced", "type": 1},
            "/users/current": {"privilege": {"sites": [{"key": "site-id", "category": "advanced"}]}},
            "/setting/profiles/timeranges": {"data": []},
            "/switches/ports": {"data": [{"mac": "00-00-5E-00-53-01", "supportIpv6Acl": True,
                "ports": [{"port": 1}, {"port": 2}], "lags": [{"lagId": 1, "ports": [3, 4]}]}],
                "stackData": [{"stackId": "stack-a", "masterMac": "00-00-5E-00-53-02", "lags": [], "member": [
                    {"mac": "00-00-5E-00-53-02", "unit": 1, "active": True, "supportIpv6Acl": True,
                     "ports": [{"port": 6, "standardPort": {"unit": 1, "slot": 0, "port": 6}}]},
                ]}]},
            "/setting/wan-ports": {"enable": True, "wanPorts": []},
            "/setting/vpns/pptpAndL2tp": [],
            "/setting/firewall/gateway-acls/config-mode": {"data": {"mode": 0}},
            "/setting/capacity": {"ipPortGroup": True},
            "/setting/lan/networks/interface": {"data": [{"id": "network-a", "vlan": 10,
                                                          "lanNetworkIpv6Config": {"enable": True}}]},
            "/setting/ssids": {"ssids": []},
            "/setting/profiles/groups": {"data": [
                {"groupId": "ip-a", "type": 0, "ipList": [{"ip": "192.0.2.0", "mask": 24}]},
                {"groupId": "ip-any", "type": 0, "ipList": [{"ip": "0.0.0.0", "mask": 0}]},
            ]},
        }
        for suffix, result in responses.items():
            if path.endswith(suffix):
                return result
        raise AssertionError("Unexpected offline controller route")

    def reorder(self, payload):
        for row in self.rules:
            if row["type"] == payload["type"]:
                row["index"] = payload["indexes"][row["id"]]

    def edit_or_delete(self, method, identity, payload):
        matches = [row for row in self.rules if row["id"] == identity]
        assert len(matches) == 1
        if method == "put":
            matches[0].update(deepcopy(payload))
        else:
            assert method == "delete" and payload is None
            self.rules.remove(matches[0])

    def request(self, method, url, **kwargs):
        self.requests.append((method, url, deepcopy(kwargs)))
        path = urlsplit(url).path
        if path.endswith("/login"):
            return FakeResponse("application/json", {"errorCode": 0, "result": {"token": "renewed-synthetic-token"}})
        if method != "get" and self.before_write is not None:
            return self.before_write()
        if path.endswith("/setting/firewall/acls"):
            if method == "get":
                rows = [row for row in self.rules if row["type"] == kwargs["params"]["type"]]
                result = {"data": deepcopy(rows), "totalRows": len(rows), "currentPage": 1, "currentSize": 100,
                          "resource": 0, "supportIpv6": True, "supportVpn": True, "supportLanToLan": True,
                          "supportSyslog": False, "aclDisable": True}
            else:
                assert method == "post"
                saved = deepcopy(kwargs["json"])
                saved.pop("biDirectional", None)  # Request-only control, absent in the observed rule DTO.
                self.rules.append({**saved, "id": "new-rule", "index": 13, "siteId": "site-id", "resource": 0})
                # The source contract does not require or trust a returned ID.
                result = None
        elif path.endswith("/cmd/acls/modifyIndex"):
            assert method == "post"
            self.reorder(kwargs["json"])
            result = None
        elif "/setting/firewall/acls/" in path:
            self.edit_or_delete(method, path.rsplit("/", 1)[-1], kwargs["json"])
            result = None
        else:
            assert method == "get"
            result = self.reference_result(path)
        if method != "get" and self.after_write is not None:
            self.after_write(self)
        return FakeResponse("application/json", {"errorCode": 0, "result": result})


def client():
    session = AclSession()
    api = OmadaApiConnection("https://omada.example", "synthetic-user", "synthetic-pass", cast(ClientSession, session))
    api._controller_id = "controller-id"
    api._csrf_token = "synthetic-token"
    api._last_logon = time.time()
    return OmadaSiteClient("site-id", api), session


def create_request():
    return EapAclCreate("synthetic", AclPolicy.DENY, (6,), AclSelector(SelectorKind.IP_GROUP, ("ip-a",)),
                        AclSelector(SelectorKind.IP_GROUP, ("ip-any",)))


@pytest.mark.parametrize("family", list(AclFamily))
def test_all_families_create_edit_disable_and_delete_through_real_wrapper(family):
    from tplink_omada_client.acl_models import (
        AllPortsBinding,
        EapAclUpdate,
        GatewayAclCreate,
        GatewayAclUpdate,
        GatewayDirection,
        SwitchAclCreate,
        SwitchAclUpdate,
    )

    site, session = client()
    common = create_request()
    fields = {"name": common.name, "policy": common.policy, "protocols": common.protocols,
              "source": common.source, "destination": common.destination}
    if family is AclFamily.GATEWAY:
        request = GatewayAclCreate(**fields, direction=GatewayDirection(lan_to_wan=True))
        update = GatewayAclUpdate(enabled=False)
    elif family is AclFamily.SWITCH:
        request = SwitchAclCreate(**fields, binding=AllPortsBinding())
        update = SwitchAclUpdate(enabled=False)
    else:
        request, update = common, EapAclUpdate(enabled=False)
    preview = asyncio.run(site.preview_acl_create(request))
    identity = asyncio.run(site.create_acl(request, expected=preview)).identities[0]
    assert identity.family is family
    result = asyncio.run(site.update_acl(identity, update))
    assert result.snapshot.rules[0].enabled is False
    asyncio.run(site.delete_acl(identity))
    assert session.rules == []
    assert [method for method, _, _ in session.requests if method != "get"] == ["post", "put", "delete"]


def test_create_is_explicit_and_verified_from_complete_saved_state_without_a_returned_id():
    site, session = client()
    operation = site.create_acl
    assert callable(operation), "The typed ACL write lifecycle is missing"
    result = asyncio.run(operation(create_request()))
    assert result.identities == (AclIdentity(AclFamily.EAP, "new-rule"),)
    assert result.snapshot.rules[0].index == 13
    assert result.snapshot.rules[0].source_ids == ("ip-a",)
    writes = [(method, url, kwargs) for method, url, kwargs in session.requests if method != "get"]
    assert len(writes) == 1 and writes[0][0] == "post"
    assert writes[0][1].endswith("/sites/site-id/setting/firewall/acls")
    assert writes[0][2]["json"]["type"] == 2
    assert session.requests[-1][0] == "get"


def test_edit_disables_the_bound_rule_without_changing_its_match_or_assignment():
    from tplink_omada_client.acl_models import EapAclUpdate

    site, session = client()
    identity = asyncio.run(site.create_acl(create_request())).identities[0]
    operation = site.update_acl
    assert callable(operation), "Verified partial edit is missing"
    before = deepcopy(session.rules[0])
    result = asyncio.run(operation(identity, EapAclUpdate(enabled=False)))
    assert result.identities == (identity,)
    assert result.snapshot.rules[0].enabled is False
    assert session.rules[0] == {**before, "status": False}
    assert [method for method, _, _ in session.requests if method != "get"] == ["post", "put"]


def test_delete_verifies_absence_and_sends_no_body():
    site, session = client()
    identity = asyncio.run(site.create_acl(create_request())).identities[0]
    operation = site.delete_acl
    assert callable(operation), "Verified delete is missing"
    assert asyncio.run(operation(identity)) is None
    assert session.rules == []
    writes = [(method, url, kwargs) for method, url, kwargs in session.requests if method != "get"]
    assert [method for method, _, _ in writes] == ["post", "delete"]
    assert writes[-1][1].endswith("/setting/firewall/acls/new-rule")
    assert writes[-1][2]["json"] is None


def test_preview_is_get_only_and_stale_noop_refuses_before_put():
    from tplink_omada_client.acl_models import EapAclUpdate

    site, session = client()
    request = create_request()
    preview = asyncio.run(site.preview_acl_create(request))
    assert all(method == "get" for method, _, _ in session.requests)
    identity = asyncio.run(site.create_acl(request, expected=preview)).identities[0]
    inspected = asyncio.run(site.preview_acl_update(identity, EapAclUpdate()))
    assert inspected.no_op
    session.rules[0]["name"] = "changed by another actor"
    before_calls = len(session.requests)
    with pytest.raises(ValueError, match="changed"):
        asyncio.run(site.update_acl(identity, EapAclUpdate(), expected=inspected))
    assert all(method == "get" for method, _, _ in session.requests[before_calls:])


def test_acknowledged_write_with_wrong_saved_match_is_uncertain_without_retry_or_cleanup():
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    session.after_write = lambda state: state.rules[0].update(sourceIds=["ip-any"])
    with pytest.raises(AclWriteUncertain) as caught:
        asyncio.run(site.create_acl(create_request()))
    assert caught.value.acknowledged and caught.value.observed is not None
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]


def test_successful_noop_sends_no_put():
    from tplink_omada_client.acl_models import EapAclUpdate

    site, session = client()
    identity = asyncio.run(site.create_acl(create_request())).identities[0]
    result = asyncio.run(site.update_acl(identity, EapAclUpdate()))
    assert result.no_op
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]


def test_definitive_server_rejection_is_not_reported_as_an_ambiguous_write():
    from tplink_omada_client.exceptions import RequestFailed

    site, session = client()
    session.before_write = lambda: FakeResponse("application/json", {"errorCode": 42, "msg": "synthetic-private-message"})
    with pytest.raises(RequestFailed) as caught:
        asyncio.run(site.create_acl(create_request()))
    assert caught.value.application_rejection
    assert "synthetic-private-message" not in str(caught.value)
    assert session.rules == []


def test_cancellation_after_handoff_propagates_with_recovery_context_and_no_retry():
    site, session = client()

    def cancelled(state):
        raise asyncio.CancelledError()

    session.after_write = cancelled
    with pytest.raises(asyncio.CancelledError) as caught:
        asyncio.run(site.create_acl(create_request()))
    context = getattr(caught.value, "acl_write_context", None)
    assert context is not None and context.attempt_count == 1
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]


def test_move_verifies_complete_sparse_chain_and_keeps_disabled_rules():
    from test_acl_ordering import chain

    site, session = client()
    session.rules = [rule.raw_data for rule in chain().rules]
    operation = site.move_acl
    assert callable(operation), "Verified relative placement is missing"
    result = asyncio.run(operation(AclIdentity(AclFamily.EAP, "c"), AclIdentity(AclFamily.EAP, "a"), before=True))
    assert [(row.id, row.index) for row in sorted(result.snapshot.rules, key=lambda row: row.index)] == [
        ("c", 4), ("a", 17), ("b", 93), ("d", 105)]
    assert next(row for row in result.snapshot.rules if row.id == "b").enabled is False
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]


def test_rejection_after_inherited_auth_redispatch_remains_uncertain():
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    replies = iter([FakeResponse("text/html"),
                    FakeResponse("application/json", {"errorCode": 42, "msg": "synthetic rejection"})])
    session.before_write = lambda: next(replies)
    with pytest.raises(AclWriteUncertain) as caught:
        asyncio.run(site.create_acl(create_request()))
    assert caught.value.attempt_count == 2
    assert len([url for method, url, _ in session.requests if method == "post" and url.endswith("/setting/firewall/acls")]) == 2


@pytest.mark.parametrize("payload", [{"errorCode": False}, {"errorCode": "0"}, {"unexpected": "synthetic-private-value"}])
def test_malformed_write_ack_is_uncertain_and_diagnostics_do_not_echo_response(payload):
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    session.before_write = lambda: FakeResponse("application/json", payload)
    with pytest.raises(AclWriteUncertain) as caught:
        asyncio.run(site.create_acl(create_request()))
    assert "synthetic-private-value" not in str(caught.value)
    assert len([method for method, _, _ in session.requests if method != "get"]) == 1


def test_paired_create_verifies_two_new_identities_without_a_reverse_name_convention():
    from tplink_omada_client.acl_models import AllPortsBinding, SwitchAclCreate

    site, session = client()
    common = create_request()
    request = SwitchAclCreate(common.name, common.policy, common.protocols, common.source, common.destination,
                              AllPortsBinding(), bi_directional=True)

    def add_reverse(state):
        original = state.rules[0]
        state.rules.append({**deepcopy(original), "id": "reverse-rule", "index": 39, "name": "controller-chosen label",
                            "sourceType": original["destinationType"], "sourceIds": original["destinationIds"],
                            "destinationType": original["sourceType"], "destinationIds": original["sourceIds"]})

    session.after_write = add_reverse
    result = asyncio.run(site.create_acl(request))
    assert {identity.id for identity in result.identities} == {"new-rule", "reverse-rule"}
    assert len([method for method, _, _ in session.requests if method != "get"]) == 1


def test_paired_create_does_not_reuse_an_existing_reverse_match_as_a_new_result():
    from tplink_omada_client.acl_models import AllPortsBinding, SwitchAclCreate
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    common = create_request()
    request = SwitchAclCreate(common.name, common.policy, common.protocols, common.source, common.destination,
                              AllPortsBinding(), bi_directional=True)
    session.rules = [{"id": "existing-reverse", "type": 1, "index": 39, "resource": 0, "name": "pre-existing",
                      "status": True, "policy": 0, "protocols": [6], "sourceType": 1, "sourceIds": ["ip-any"],
                      "destinationType": 1, "destinationIds": ["ip-a"], "bindingType": 0, "customAclPorts": [],
                      "etherType": {"enable": False}}]
    with pytest.raises(AclWriteUncertain):
        asyncio.run(site.create_acl(request))
    assert len(session.rules) == 2
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]


def test_device_telemetry_changes_do_not_invalidate_the_same_explicit_port_assignment():
    from tplink_omada_client.acl_models import CustomPortsBinding, SwitchAclCreate, SwitchPortBinding

    site, session = client()
    original_reader = session.reference_result

    def changing_telemetry(path):
        result = original_reader(path)
        if path.endswith("/switches/ports"):
            result["data"][0]["uptime"] = len(session.requests)
            result["data"][0]["ports"][0]["rxBytes"] = len(session.requests)
        return result

    session.reference_result = changing_telemetry
    common = create_request()
    request = SwitchAclCreate(common.name, common.policy, common.protocols, common.source, common.destination,
                              CustomPortsBinding((SwitchPortBinding("00-00-5E-00-53-01", port_ids=(1,)),)))
    result = asyncio.run(site.create_acl(request))
    assert result.identities == (AclIdentity(AclFamily.SWITCH, "new-rule"),)


def test_changed_reference_refuses_before_dispatch_even_when_the_wire_ids_are_unchanged():
    site, session = client()
    request = create_request()
    preview = asyncio.run(site.preview_acl_create(request))
    original = session.reference_result

    def changed_group(path):
        result = original(path)
        if path.endswith("/setting/profiles/groups"):
            result["data"][0]["ipList"][0]["mask"] = 25
        return result

    session.reference_result = changed_group
    with pytest.raises(ValueError, match="changed"):
        asyncio.run(site.create_acl(request, expected=preview))
    assert all(method == "get" for method, _, _ in session.requests)


def test_vanished_bound_id_never_falls_back_to_a_sibling_name():
    from tplink_omada_client.acl_models import EapAclUpdate

    site, session = client()
    identity = asyncio.run(site.create_acl(create_request())).identities[0]
    preview = asyncio.run(site.preview_acl_update(identity, EapAclUpdate(enabled=False)))
    session.rules[0].update(id="different-id", name=identity.id)
    previous_writes = len([method for method, _, _ in session.requests if method != "get"])
    with pytest.raises(ValueError):
        asyncio.run(site.update_acl(identity, EapAclUpdate(enabled=False), expected=preview))
    assert len([method for method, _, _ in session.requests if method != "get"]) == previous_writes


@pytest.mark.parametrize("flag", [None, 0, "unknown"])
def test_missing_or_unrecognised_gateway_direction_profile_refuses_before_dispatch(flag):
    from tplink_omada_client.acl_models import GatewayAclCreate, GatewayDirection

    site, session = client()
    original = session.request

    def unknown_profile(method, url, **kwargs):
        response = original(method, url, **kwargs)
        if method == "get" and urlsplit(url).path.endswith("/setting/firewall/acls"):
            response._payload["result"].pop("supportVpn")
            if flag is not None:
                response._payload["result"]["supportVpn"] = flag
        return response

    session.request = unknown_profile
    common = create_request()
    request = GatewayAclCreate(common.name, common.policy, common.protocols, common.source, common.destination,
                               GatewayDirection(lan_to_wan=True))
    with pytest.raises(ValueError, match="direction.*profile"):
        asyncio.run(site.create_acl(request))
    assert all(method == "get" for method, _, _ in session.requests)


@pytest.mark.parametrize("allocation", ["new-rule", "unrelated-rule"])
def test_custom_switch_create_accounts_only_for_its_verified_new_firmware_allocation(allocation):
    from tplink_omada_client.acl_models import CustomPortsBinding, SwitchAclCreate, SwitchPortBinding
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    original = session.reference_result

    def allocated_reference(path):
        result = original(path)
        if path.endswith("/switches/ports"):
            result["data"][0]["oldFirmwareUsed"] = allocation if session.rules else ""
        return result

    session.reference_result = allocated_reference
    common = create_request()
    request = SwitchAclCreate(common.name, common.policy, common.protocols, common.source, common.destination,
                              CustomPortsBinding((SwitchPortBinding("00-00-5E-00-53-01", (1,)),)))
    if allocation == "unrelated-rule":
        with pytest.raises(AclWriteUncertain):
            asyncio.run(site.create_acl(request))
    else:
        result = asyncio.run(site.create_acl(request))
        assert result.identities == (AclIdentity(AclFamily.SWITCH, "new-rule"),)
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]
    assert session.rules[0]["customAclPorts"] == [{"mac": "00-00-5E-00-53-01", "customPortIds": [1], "customLagIds": []}]


def test_move_collects_and_verifies_a_disabled_sparse_chain_across_pages():
    from test_acl_builders import eap_row

    site, session = client()
    session.rules = [eap_row(id=f"rule-{n}", index=4 + n * 13, name=f"rule-{n}", status=n % 2 == 0) for n in range(130)]
    original = session.request

    def paginated(method, url, **kwargs):
        response = original(method, url, **kwargs)
        if method == "get" and urlsplit(url).path.endswith("/setting/firewall/acls"):
            result = response._payload["result"]
            page = kwargs["params"]["currentPage"]
            result["currentPage"] = page
            result["data"] = result["data"][(page - 1) * 100:page * 100]
        return response

    session.request = paginated
    before = {row["id"]: {key: value for key, value in row.items() if key != "index"} for row in session.rules}
    result = asyncio.run(site.move_acl(AclIdentity(AclFamily.EAP, "rule-129"), AclIdentity(AclFamily.EAP, "rule-0"), before=True))
    ordered = sorted(result.snapshot.rules, key=lambda rule: rule.index)
    assert [rule.id for rule in ordered] == ["rule-129", *[f"rule-{n}" for n in range(129)]]
    assert [rule.index for rule in ordered] == [4 + n * 13 for n in range(130)]
    assert sum(not rule.enabled for rule in ordered) == 65
    assert {rule.id: {key: value for key, value in rule.raw_data.items() if key != "index"} for rule in ordered} == before
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]
    assert any(kwargs.get("params", {}).get("currentPage") == 2 for _, _, kwargs in session.requests)


def test_read_failure_before_dispatch_is_not_a_write_uncertainty():
    site, session = client()

    def unavailable(path):
        raise TimeoutError("synthetic read failure")

    session.reference_result = unavailable
    with pytest.raises(TimeoutError):
        asyncio.run(site.create_acl(create_request()))
    assert all(method == "get" for method, _, _ in session.requests)


def test_readback_failure_after_acknowledgement_retains_uncertainty():
    from tplink_omada_client.exceptions import AclWriteUncertain

    site, session = client()
    original = session.request

    def unavailable_after_save(method, url, **kwargs):
        if method == "get" and session.rules:
            raise TimeoutError("synthetic readback failure")
        return original(method, url, **kwargs)

    session.request = unavailable_after_save
    with pytest.raises(AclWriteUncertain) as caught:
        asyncio.run(site.create_acl(create_request()))
    assert caught.value.acknowledged
    assert len(session.rules) == 1
