"""Explicit read-only adapters for the controller's ACL reference collections."""

from awesomeversion import AwesomeVersion

from .acl_countries import COUNTRIES
from .acl_models import AclContext, AclFamily, AclReference, AclReferences, ReferenceKind, _encode


def _dict_rows(value) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise TypeError("Malformed ACL reference collection")
    return value


def _page_count(response: dict, key: str) -> int:
    value = response.get(key)
    if type(value) is not int:
        raise ValueError("Malformed ACL reference pagination metadata")
    return value


def _reference_page(response, page: int, *, stacked: bool) -> tuple[list[dict], list[dict], tuple[int, int] | None]:
    if isinstance(response, list):
        return _dict_rows(response), [], None
    if not isinstance(response, dict):
        raise TypeError("Malformed ACL reference response")
    rows = _dict_rows(response.get("data"))
    stack_data = response.get("stackData")
    stacks = _dict_rows([] if stack_data is None else stack_data) if stacked else []
    if not any(key in response for key in ("currentPage", "currentSize", "totalRows")):
        return rows, stacks, None
    current = _page_count(response, "currentPage")
    size = _page_count(response, "currentSize")
    total = _page_count(response, "totalRows")
    if current != page or size < 0 or total < 0 or (size == 0 and total != 0):
        raise ValueError("ACL reference page did not advance safely")
    if len(rows) + len(stacks) > size:
        raise ValueError("ACL reference page exceeds its declared size")
    return rows, stacks, (size, total)


async def _collection(api, site_id: str, endpoint: str, params=None, *, paged=False, stacked=False):
    """Honor unpaged UI collections and reconcile every declared paged total."""
    rows, stacks = [], []
    total = None
    size = 100
    for page in range(1, 10001):
        query = dict(params or {})
        if paged:
            query.update(currentPage=page, currentPageSize=size)
        response = await api.request("get", api.format_url(endpoint, site_id), params=query or None)
        batch, stack_batch, counts = _reference_page(response, page, stacked=stacked)
        rows.extend(batch)
        stacks.extend(stack_batch)
        if counts is None:
            if page != 1:
                raise ValueError("ACL reference pagination disappeared mid-read")
            return rows, stacks
        size, observed_total = counts
        if total is not None and total != observed_total:
            raise ValueError("ACL reference total changed between pages")
        total = observed_total
        count = len(rows) + len(stacks)
        if count > total or (count < total and not batch and not stack_batch):
            raise ValueError("Incomplete ACL reference collection")
        if count == total:
            return rows, stacks
        paged = True
    raise ValueError("ACL reference collection exceeded the safe page bound")


def _named_refs(context, kind: ReferenceKind, rows: list[dict], key: str):
    return [AclReference.from_data(context, kind, row.get(key), row) for row in rows]


def _group_refs(context, rows: list[dict]):
    entries = []
    for row in rows:
        if type(row.get("type")) is not int:
            raise ValueError("Missing ACL reference group kind")
        entries.append(AclReference.from_data(context, ReferenceKind.GROUP, row.get("groupId"), row, group_type=row["type"]))
    return entries


async def _ssid_refs(api, site_id: str, context, family: AclFamily):
    response = await api.request("get", api.format_url("setting/ssids", site_id), params={
        "type": 2 if family is AclFamily.GATEWAY else 1,
    })
    if not isinstance(response, dict):
        raise TypeError("Malformed nested SSID reference response")
    entries = []
    for group in _dict_rows(response.get("ssids")):
        wlan_id = group.get("wlanId")
        if not isinstance(wlan_id, str) or not wlan_id or group.get("siteId", site_id) != site_id:
            raise ValueError("Unrecognised or cross-site SSID parent scope")
        for ssid in _dict_rows(group.get("ssidList")):
            entries.append(AclReference.from_data(context, ReferenceKind.SSID, ssid.get("ssidId"), ssid, wlan_id=wlan_id))
    return entries


async def _site_category(api, site_id: str) -> str:
    """Use the explicit site identity, never the UI's last-selected workspace."""
    response = await api.request("get", api.format_url("users/current"))
    if not isinstance(response, dict) or not isinstance(response.get("privilege"), dict):
        raise TypeError("Malformed ACL site eligibility response")
    matches = [site for site in _dict_rows(response["privilege"].get("sites")) if site.get("key") == site_id]
    if len(matches) != 1 or matches[0].get("category") not in {"advanced", "basic", "pro", "lite"}:
        raise ValueError("Cannot establish the selected site's ACL feature category")
    return matches[0]["category"]


async def _gateway_licensing(api, site_id: str, info: dict) -> dict:
    """Mirror the source license service, using the selected site rather than UI state."""
    category = info.get("omadacCategory")
    if category not in {"advanced", "pro", "lite"}:
        category = None
    site_category = await _site_category(api, site_id)
    cloud_base = type(info.get("type")) is int and info["type"] == 20
    return {"controller_category": category, "site_category": site_category,
            "domain_groups_licensed": category == "pro" and (cloud_base or site_category == "pro")}


async def _gateway_remote_log(api, site_id: str) -> bool | None:
    capabilities = await api.request("get", api.format_url("setting/firewall/acls", site_id), params={
        "type": 0, "currentPage": 1, "currentPageSize": 1,
    })
    if not isinstance(capabilities, dict) or capabilities.get("supportSyslog") is not True:
        return None
    # Only the existing enable flag is retained, never the rest of site settings.
    settings = await api.request("get", api.format_url("setting", site_id))
    remote = settings.get("remoteLog") if isinstance(settings, dict) else None
    enabled = remote.get("enable") if isinstance(remote, dict) else None
    return enabled if type(enabled) is bool else None


async def _gateway_refs(api, site_id: str, context):
    response = await api.request("get", api.format_url("setting/wan-ports", site_id), params={"filters.function": 0})
    if not isinstance(response, dict) or type(response.get("enable")) is not bool:
        raise ValueError("Unrecognised gateway WAN capability response")
    entries = _named_refs(context, ReferenceKind.WAN, _dict_rows(response.get("wanPorts", [])), "portUuid")
    vpns, _ = await _collection(api, site_id, "setting/vpns/pptpAndL2tp", {"type": 1})
    entries.extend(_named_refs(context, ReferenceKind.VPN, vpns, "id"))
    mode = await api.request("get", api.format_url("setting/firewall/gateway-acls/config-mode", site_id))
    if not isinstance(mode, dict) or not isinstance(mode.get("data"), dict) or type(mode["data"].get("mode")) is not int:
        raise ValueError("Unrecognised gateway ACL dialect response")
    capacity = await api.request("get", api.format_url("setting/capacity", site_id))
    if not isinstance(capacity, dict):
        raise TypeError("Malformed gateway reference capability response")
    if "ipPortGroup" in capacity and type(capacity["ipPortGroup"]) is not bool:
        raise ValueError("Unrecognised gateway port-group capability")
    info = (await api.get_controller_info()).raw_data
    controller_version = AwesomeVersion(info.get("controllerVer") or "0")
    metadata = {"gateway_mode": mode["data"]["mode"], "gateway_available": response["enable"],
                "ip_port_group": capacity.get("ipPortGroup") is not False,
                "lan_to_lan_ip_port_group": (
                    capacity.get("ipPortGroup") is True and controller_version >= AwesomeVersion("6.1.0")
                ),
                "remote_log_enabled": await _gateway_remote_log(api, site_id),
                **await _gateway_licensing(api, site_id, info)}
    entries.extend(AclReference.from_data(context, ReferenceKind.COUNTRY, name, {"name": name, "code": code})
                   for name, code in COUNTRIES)
    return entries, metadata


async def read_acl_references(api, site_id: str, family: AclFamily) -> AclReferences:
    """Read the same family-specific resource sets used by the current UI."""
    if not isinstance(family, AclFamily):
        raise TypeError("Expected a named ACL family")
    context = AclContext.from_connection(api, site_id)
    networks, _ = await _collection(api, site_id, "setting/lan/networks/interface",
                                    None if family is AclFamily.GATEWAY else {"vlanType": 0})
    groups, _ = await _collection(api, site_id, "setting/profiles/groups")
    entries = _named_refs(context, ReferenceKind.NETWORK, networks, "id") + _group_refs(context, groups)
    metadata = {}
    if family is not AclFamily.SWITCH:
        entries.extend(await _ssid_refs(api, site_id, context, family))
    if family is not AclFamily.EAP:
        schedules, _ = await _collection(api, site_id, "setting/profiles/timeranges")
        entries.extend(_named_refs(context, ReferenceKind.SCHEDULE, schedules, "id"))
    if family is AclFamily.SWITCH:
        switches, stacks = await _collection(api, site_id, "switches/ports", paged=True, stacked=True)
        entries.extend(_named_refs(context, ReferenceKind.SWITCH, switches, "mac"))
        entries.extend(_named_refs(context, ReferenceKind.STACK, stacks, "stackId"))
    if family is AclFamily.GATEWAY:
        extra, metadata = await _gateway_refs(api, site_id, context)
        entries.extend(extra)
    return AclReferences(context, family, tuple(entries), _encode(metadata))
