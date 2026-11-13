"""Synthetic response-model and inventory contracts for all ACL families."""

import asyncio
from copy import deepcopy
from typing import cast

import pytest

from tplink_omada_client.networks import EapAcl, GatewayAcl, SwitchAcl
from tplink_omada_client.omadaapiconnection import OmadaApiConnection


def rule(family=1, identity="rule-a", index=3, **changes):
    data = {
        "id": identity, "siteId": "site-id", "type": family, "name": "synthetic rule",
        "status": False, "index": index, "policy": 0, "protocols": [256],
        "sourceType": 6, "sourceIds": ["ipv6-group"], "destinationType": 6,
        "destinationIds": ["ipv6-any"], "resource": 0,
    }
    data.update(changes)
    return data


@pytest.mark.parametrize("family, model", [(0, GatewayAcl), (1, SwitchAcl), (2, EapAcl)])
def test_all_family_response_properties_preserve_unknown_readable_data(family, model):
    data = rule(family, futureCondition={"vendorMode": 7})
    observed = model(data)
    assert observed.id == "rule-a"
    assert observed.name == "synthetic rule"
    assert observed.family == family
    assert observed.enabled is False
    assert observed.index == 3
    assert observed.policy == 0
    assert observed.protocols == (256,)
    assert observed.source_type == 6
    assert observed.source_ids == ("ipv6-group",)
    assert observed.destination_ids == ("ipv6-any",)
    assert observed.raw_data["futureCondition"] == {"vendorMode": 7}


class InventoryApi:
    """A read-only fixture boundary; no configuration/controller access."""

    controller_info: dict

    _controller_id = "controller-id"
    _url = "https://omada.example"

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    async def get_controller_info(self):
        from tplink_omada_client.definitions import OmadaControllerInfo

        self.calls.append(("get", self._url + "/api/info", None))
        return OmadaControllerInfo(getattr(self, "controller_info", {"omadacCategory": "advanced", "type": 1}))

    def format_url(self, endpoint, site=None):
        scope = f"sites/{site}/" if site is not None else ""
        return f"https://omada.example/controller-id/api/v2/{scope}{endpoint}"

    async def request(self, method, url, params=None, **kwargs):
        assert method == "get", "Inventory must never dispatch a mutation"
        self.calls.append((method, url, deepcopy(params)))
        return deepcopy(self.responses.pop(0))


def page(family, number, rows, total=3, **metadata):
    return {"currentPage": number, "currentSize": 1, "totalRows": total, "data": rows,
            "resource": 0, "supportIpv6": True, **metadata}


@pytest.mark.parametrize("family", [0, 1, 2])
def test_snapshot_reads_complete_family_chain_and_detaches_observations(family):
    from tplink_omada_client.acl_models import AclFamily
    from tplink_omada_client.omadasiteclient import OmadaSiteClient

    responses = [page(family, n, [rule(family, f"rule-{n}", n * 4)]) for n in range(1, 4)]
    api = InventoryApi(responses)
    snapshot = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_snapshot(AclFamily(family)))
    assert [r.id for r in snapshot.rules] == ["rule-1", "rule-2", "rule-3"]
    assert snapshot.capabilities["supportIpv6"] is True
    assert snapshot.context.site_id == "site-id"
    assert snapshot.context.controller_id == "controller-id"
    assert [call[2]["currentPage"] for call in api.calls] == [1, 2, 3]
    assert all(call[2]["type"] == family for call in api.calls)
    snapshot.rules[0].raw_data["name"] = "caller changed it"
    snapshot.capabilities["supportIpv6"] = False
    assert snapshot.rules[0].name == "synthetic rule"
    assert snapshot.capabilities["supportIpv6"] is True
    assert responses[0]["data"][0]["name"] == "synthetic rule"


@pytest.mark.parametrize("bad_rows, second_page, reason", [
    ([rule(2)], None, "different family"),
    ([rule(siteId="other-site")], None, "another site's"),
    ([rule(identity="../unsafe")], None, "Unsafe"),
    ([rule(status="false")], None, "enabled state"),
    ([rule(index=True)], None, "priority slot"),
    ([rule()], page(1, 2, [rule()], total=2), "Duplicate"),
    ([rule()], page(1, 1, [rule(identity="rule-b")], total=2), "advance"),
    ([rule()], page(1, 2, [], total=2), "Incomplete"),
    ([rule()], page(1, 2, [rule(identity="rule-b")], total=4), "changed between pages"),
])
def test_inventory_rejects_unsafe_or_incomplete_observations(bad_rows, second_page, reason):
    from tplink_omada_client.acl_models import AclFamily
    from tplink_omada_client.omadasiteclient import OmadaSiteClient

    responses = [page(1, 1, bad_rows, total=2 if second_page else 1)]
    if second_page:
        responses.append(second_page)
    api = InventoryApi(responses)
    with pytest.raises(ValueError, match=reason):
        asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_snapshot(AclFamily.SWITCH))


def test_empty_inventory_retains_root_capabilities():
    from tplink_omada_client.acl_models import AclFamily
    from tplink_omada_client.omadasiteclient import OmadaSiteClient

    api = InventoryApi([page(0, 1, [], total=0, supportCountry=True)])
    snapshot = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_snapshot(AclFamily.GATEWAY))
    assert snapshot.rules == ()
    assert snapshot.capabilities["supportCountry"] is True
    assert len(api.calls) == 1


def test_family_specific_saved_conditions_and_bindings_are_readable():
    switch = SwitchAcl(rule(bindingType=3, networkId="network-a", bindingBridgeVlan=20,
                            customAclPorts=[], customAclOsws=["switch-a"], customAclStacks=["stack-a"],
                            etherType={"enable": True, "value": "86DD"}, timeRangeId="schedule-a"))
    assert switch.binding_type == 3
    assert switch.network_id == "network-a"
    assert switch.bridge_vlan == 20
    assert switch.custom_switches == ("switch-a",)
    assert switch.custom_stacks == ("stack-a",)
    assert switch.ether_type == {"enable": True, "value": "86DD"}
    assert switch.schedule_id == "schedule-a"
    gateway = GatewayAcl(rule(0, direction={"lanToLan": True}, stateMode=1, states={"new": True}, syslog=False))
    assert gateway.direction == {"lanToLan": True}
    assert gateway.state_mode == 1
    assert gateway.states == {"new": True}
    assert gateway.syslog is False


@pytest.mark.parametrize("family, model, method", [
    (0, GatewayAcl, "get_gateway_acls"), (1, SwitchAcl, "get_switch_acls"), (2, EapAcl, "get_eap_acls"),
])
def test_public_family_readers_return_existing_response_class(family, model, method):
    from tplink_omada_client.omadasiteclient import OmadaSiteClient

    api = InventoryApi([page(family, 1, [rule(family)], total=1)])
    rows = asyncio.run(getattr(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)), method)())
    assert len(rows) == 1
    assert type(rows[0]) is model
