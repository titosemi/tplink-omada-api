"""Typed, complete same-site ACL reference observations (synthetic data only)."""

import asyncio
from typing import cast

import pytest
from test_acls import InventoryApi, page

from tplink_omada_client.omadaapiconnection import OmadaApiConnection
from tplink_omada_client.omadasiteclient import OmadaSiteClient


def basic_references():
    return [
        {"data": [{"id": "shared", "name": "synthetic network", "vlan": 10,
                   "lanNetworkIpv6Config": {"enable": True}}]},
        {"data": [
            {"groupId": "shared", "name": "synthetic IPv4", "type": 0, "ipList": [{"ip": "192.0.2.0", "mask": 24}]},
            {"groupId": "shared", "name": "synthetic IPv6", "type": 3, "ipv6List": [{"ip": "2001:db8::", "prefix": 64}]},
        ]},
    ]


def ssids():
    return {"ssids": [{"wlanId": "wlan-group", "wlanName": "synthetic WLAN", "ssidList": [
        {"ssidId": "shared", "ssidName": "synthetic SSID", "vlanId": 10},
    ]}]}


class GatewayReferenceApi(InventoryApi):
    """Separate optional dependency reads from the sequential resource-page fixture."""

    def __init__(self, responses, *, capabilities=None, remote_log=None):
        super().__init__(responses)
        self.capabilities = capabilities or {"supportSyslog": False}
        self.remote_log = remote_log

    async def request(self, method, url, params=None, **kwargs):
        if url.endswith("/setting/firewall/acls"):
            assert method == "get"
            self.calls.append((method, url, params))
            return self.capabilities
        if url.endswith("/setting"):
            assert method == "get"
            self.calls.append((method, url, params))
            return self.remote_log
        return await super().request(method, url, params, **kwargs)


def test_reference_namespaces_and_group_kinds_never_alias():
    from tplink_omada_client.acl_models import AclFamily, ReferenceKind

    api = InventoryApi([*basic_references(), ssids()])
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.EAP))
    assert refs.find(ReferenceKind.NETWORK, "shared").data["vlan"] == 10
    assert refs.find(ReferenceKind.GROUP, "shared", group_type=0).data["ipList"]
    assert refs.find(ReferenceKind.GROUP, "shared", group_type=3).data["ipv6List"]
    assert refs.find(ReferenceKind.SSID, "shared").data["vlanId"] == 10
    assert refs.find(ReferenceKind.SSID, "shared").wlan_id == "wlan-group"
    with pytest.raises(ValueError):
        refs.find(ReferenceKind.GROUP, "shared", group_type=1)
    with pytest.raises(ValueError):
        refs.find(ReferenceKind.GROUP, "shared")
    with pytest.raises(ValueError):
        refs.find(ReferenceKind.SSID, "wlan-group")
    changed = refs.find(ReferenceKind.GROUP, "shared", group_type=0).data
    changed["ipList"].clear()
    assert refs.find(ReferenceKind.GROUP, "shared", group_type=0).data["ipList"]
    assert refs.context.site_id == "site-id"
    assert all(method == "get" for method, _, _ in api.calls)
    assert api.calls[0][2] == {"vlanType": 0}
    assert api.calls[2][2] == {"type": 1}


@pytest.mark.parametrize(("version", "capacity", "lan_groups"), [
    ("5.15.24", {"ipPortGroup": True}, False),
    ("6.1.0", {"ipPortGroup": True}, True),
    ("6.3.0.111", {"ipPortGroup": False}, False),
    ("6.3.0.111", {}, False),
])
def test_gateway_references_use_exact_wan_ids_country_values_and_active_dialect(version, capacity, lan_groups):
    from tplink_omada_client.acl_models import AclFamily, ReferenceKind

    api = GatewayReferenceApi([
        *basic_references(), ssids(), {"data": []},
        {"enable": True, "wanPorts": [{"portUuid": "shared", "portName": "synthetic WAN"}]},
        [{"id": "shared", "name": "synthetic VPN"}],
        {"data": {"mode": 0, "supportCustomAcl": False}},
        capacity,
        {"privilege": {"sites": [{"key": "site-id", "category": "advanced"}]}},
    ])
    api.controller_info = {"omadacCategory": "advanced", "type": 1, "controllerVer": version}
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.GATEWAY))
    assert refs.find(ReferenceKind.WAN, "shared").data["portUuid"] == "shared"
    assert refs.find(ReferenceKind.VPN, "shared").data["id"] == "shared"
    assert refs.find(ReferenceKind.COUNTRY, "Andorra").data["code"] == "AD"
    with pytest.raises(ValueError):
        refs.find(ReferenceKind.COUNTRY, "AD")
    assert refs.metadata["gateway_mode"] == 0
    assert refs.metadata["ip_port_group"] is (capacity.get("ipPortGroup") is not False)
    assert refs.metadata["lan_to_lan_ip_port_group"] is lan_groups
    assert refs.metadata["site_category"] == "advanced"
    assert api.calls[0][2] is None
    assert api.calls[2][2] == {"type": 2}
    assert api.calls[4][1].endswith("setting/wan-ports")
    assert api.calls[4][2] == {"filters.function": 0}
    assert api.calls[5][2] == {"type": 1}
    assert api.calls[-1][1].endswith("/api/v2/users/current")


@pytest.mark.parametrize("controller, site_category, controller_type, licensed", [
    ("advanced", "pro", 1, False), ("pro", "advanced", 1, False), ("pro", "pro", 1, True),
    ("pro", "advanced", 20, True), ("lite", "advanced", 20, False),
])
def test_gateway_licensing_binds_controller_category_and_the_explicit_site(controller, site_category, controller_type, licensed):
    from tplink_omada_client.acl_models import AclFamily

    api = GatewayReferenceApi([
        *basic_references(), ssids(), {"data": []}, {"enable": True, "wanPorts": []}, [],
        {"data": {"mode": 0}}, {},
        {"privilege": {"sites": [{"key": "site-id", "category": site_category}]}},
    ])
    api.controller_info = {"omadacCategory": controller, "type": controller_type}
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.GATEWAY))
    assert refs.metadata.get("controller_category") == controller
    assert refs.metadata.get("domain_groups_licensed") is licensed


@pytest.mark.parametrize("enabled, expected", [(True, True), (False, False), ("true", None)])
def test_gateway_syslog_dependency_reads_only_the_existing_enablement(enabled, expected):
    from tplink_omada_client.acl_models import AclFamily

    api = GatewayReferenceApi([
        *basic_references(), ssids(), {"data": []}, {"enable": True, "wanPorts": []}, [],
        {"data": {"mode": 0}}, {},
        {"privilege": {"sites": [{"key": "site-id", "category": "advanced"}]}},
    ], capabilities={"supportSyslog": True}, remote_log={
        "remoteLog": {"enable": enabled}, "unrelatedSetting": "synthetic-hidden-value",
    })
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.GATEWAY))
    assert refs.metadata.get("remote_log_enabled") is expected
    assert any(url.endswith("/setting") for _, url, _ in api.calls)
    assert all(method == "get" for method, _, _ in api.calls)
    assert "synthetic-hidden-value" not in refs._metadata_json


def test_switch_reference_pagination_includes_stack_groups_and_members():
    from tplink_omada_client.acl_models import AclFamily, ReferenceKind

    stack = {"stackId": "stack-a", "masterMac": "00-00-5E-00-53-02", "lags": [{"lagId": 4, "standardPorts": []}],
             "member": [{"mac": "00-00-5E-00-53-02", "unit": 1, "supportIpv6Acl": True,
                         "ports": [{"port": 7, "standardPort": {"unit": 1, "slot": 0, "port": 7}}]}]}
    first = {"currentPage": 1, "currentSize": 2, "totalRows": 3, "stackData": [stack], "data": [
        {"mac": "00-00-5E-00-53-01", "ports": [{"port": 1}], "lags": [{"lagId": 3, "ports": [2, 3]}]},
    ]}
    second = {"currentPage": 2, "currentSize": 2, "totalRows": 3, "stackData": [], "data": [
        {"mac": "00-00-5E-00-53-03", "ports": [{"port": 8}], "lags": []},
    ]}
    api = InventoryApi([*basic_references(), {"data": []}, first, second])
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.SWITCH))
    assert refs.find(ReferenceKind.SWITCH, "00-00-5E-00-53-01").data["lags"][0]["lagId"] == 3
    assert refs.find(ReferenceKind.SWITCH, "00-00-5E-00-53-03").data["ports"][0]["port"] == 8
    assert refs.find(ReferenceKind.STACK, "stack-a").data["member"][0]["ports"][0]["standardPort"]["port"] == 7
    with pytest.raises(ValueError):
        refs.find(ReferenceKind.SWITCH, "00-00-5E-00-53-02")
    assert [call[2]["currentPage"] for call in api.calls[-2:]] == [1, 2]


@pytest.mark.parametrize("fault", ["other-site", "duplicate", "malformed-ssid", "missing-group-kind"])
def test_reference_reader_rejects_unsafe_ownership_and_shape(fault):
    from tplink_omada_client.acl_models import AclFamily

    responses = [*basic_references(), ssids()]
    if fault == "other-site":
        responses[0]["data"][0]["siteId"] = "another-site"
    elif fault == "duplicate":
        responses[1]["data"].append(dict(responses[1]["data"][0]))
    elif fault == "malformed-ssid":
        responses[2]["ssids"][0]["ssidList"] = None
    else:
        del responses[1]["data"][0]["type"]
    with pytest.raises((ValueError, TypeError)):
        asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, InventoryApi(responses))).get_acl_references(AclFamily.EAP))


def test_inventory_diagnostic_repr_does_not_dump_private_configuration():
    from test_acls import rule

    from tplink_omada_client.acl_models import AclFamily

    api = InventoryApi([page(1, 1, [rule(name="private-synthetic-name")], total=1)])
    snapshot = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_snapshot(AclFamily.SWITCH))
    assert "private-synthetic-name" not in repr(snapshot)


def test_invalid_stack_collection_is_not_treated_as_empty():
    from tplink_omada_client.acl_models import AclFamily

    response = {"currentPage": 1, "currentSize": 0, "totalRows": 0, "data": [], "stackData": 0}
    api = InventoryApi([*basic_references(), {"data": []}, response])
    with pytest.raises((ValueError, TypeError)):
        asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.SWITCH))


def test_declared_group_pages_are_completed_instead_of_using_the_first_page_only():
    from tplink_omada_client.acl_models import AclFamily, ReferenceKind

    network, groups = basic_references()
    first = {"currentPage": 1, "currentSize": 1, "totalRows": 2, "data": groups["data"][:1]}
    second = {"currentPage": 2, "currentSize": 1, "totalRows": 2, "data": groups["data"][1:]}
    api = InventoryApi([network, first, second, ssids()])
    refs = asyncio.run(OmadaSiteClient("site-id", cast(OmadaApiConnection, api)).get_acl_references(AclFamily.EAP))
    assert refs.find(ReferenceKind.GROUP, "shared", group_type=3)
    assert api.calls[2][2] == {"currentPage": 2, "currentPageSize": 1}
