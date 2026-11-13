"""Verified WireGuard lifecycle for the controller's interface/peer API."""

import asyncio
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .exceptions import OmadaClientException
from .wireguard import (
    WireGuardInterfaceCreate,
    WireGuardInterfaceUpdate,
    WireGuardKind,
    WireGuardPeerCreate,
    WireGuardPeerUpdate,
    WireGuardRecord,
    interface_payload,
    peer_payload,
    public_key,
    redact,
    safe_id,
    updated_payload,
)

_ENDPOINTS = {WireGuardKind.INTERFACE: "setting/wireguard", WireGuardKind.PEER: "setting/wireguard/peer"}


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _kind(value):
    if not isinstance(value, WireGuardKind):
        raise TypeError("Expected a named WireGuard resource kind")
    return value


def _canonical(row):
    return {k: v for k, v in row.items() if not (k in {"endPoint", "endPointPort", "presharedKey", "comment"} and v in ("", None))}


def _page(result, page, total, support_domain):
    if not isinstance(result, dict) or not isinstance(result.get("data"), list):
        raise TypeError("Malformed WireGuard inventory")
    current, size, count = (result.get(key) for key in ("currentPage", "currentSize", "totalRows"))
    if (
        any(type(v) is not int for v in (current, size, count))
        or current != page
        or size < 0
        or count < 0
        or (size == 0 and count > 0)
        or len(result["data"]) > size
        or (total is not None and total != count)
    ):
        raise ValueError("WireGuard inventory pagination changed or is malformed")
    total = count
    domain = result.get("supportDomain", False)
    if type(domain) is not bool or (page > 1 and domain != support_domain):
        raise ValueError("WireGuard domain capability changed or is malformed")
    support_domain = domain
    return total, support_domain


@dataclass(frozen=True)
class WireGuardPreview:
    operation: str
    kind: WireGuardKind
    identity: str | None
    _payload_json: str = field(repr=False)
    _snapshot_json: str = field(repr=False)
    no_op: bool = False

    @property
    def payload(self):
        """Explicit write body, including keys; use data for normal output."""
        return json.loads(self._payload_json)

    @property
    def data(self):
        return {
            "operation": self.operation,
            "kind": self.kind.value,
            "id": self.identity,
            "payload": redact(self.payload),
            "noOp": self.no_op,
        }


class WireGuardWriteUncertain(OmadaClientException):
    """The gateway may have changed; inspect saved state before another write."""

    def __init__(self):
        super().__init__("WireGuard write could not be verified; inspect the controller before retrying. No automatic retry was attempted.")


class WireGuardClient:
    def __init__(self, api, site_id: str):
        self._api = api
        self._site_id = safe_id(site_id)

    async def _list(self, path, *, kind=None):
        rows, seen, total, support_domain = [], set(), None, False
        for page in range(1, 10001):
            result = await self._api.request(
                "get", self._api.format_url(path, self._site_id), params={"currentPage": page, "currentPageSize": 100}
            )
            total, support_domain = _page(result, page, total, support_domain)
            for row in result["data"]:
                if not isinstance(row, dict) or row.get("siteId", self._site_id) != self._site_id:
                    raise ValueError("Malformed or cross-site WireGuard resource")
                if kind is not None:
                    identity = safe_id(row.get("id"))
                    if identity in seen:
                        raise ValueError("Duplicate WireGuard resource ID")
                    seen.add(identity)
                    if not isinstance(row.get("name"), str) or type(row.get("status")) is not bool:
                        raise ValueError("Malformed WireGuard name or enabled state")
                rows.append(row)
            if len(rows) > total or (len(rows) < total and not result["data"]):
                raise ValueError("Incomplete WireGuard inventory")
            if len(rows) == total:
                return rows, support_domain
        raise ValueError("WireGuard inventory exceeded page limit")

    async def interfaces(self) -> list[WireGuardRecord]:
        rows, _ = await self._list(_ENDPOINTS[WireGuardKind.INTERFACE], kind=WireGuardKind.INTERFACE)
        return [WireGuardRecord(WireGuardKind.INTERFACE, row) for row in rows]

    async def peers(self) -> list[WireGuardRecord]:
        rows, _ = await self._list(_ENDPOINTS[WireGuardKind.PEER], kind=WireGuardKind.PEER)
        return [WireGuardRecord(WireGuardKind.PEER, row) for row in rows]

    async def status(self) -> list[dict]:
        rows, _ = await self._list("insight/wireguard")
        return redact(rows)

    async def _runtime_interfaces(self) -> list[dict]:
        rows, _ = await self._list("insight/routing/gateway")
        interfaces: dict[str, set[str]] = {}
        for row in rows:
            name = row.get("interfaceName")
            if not isinstance(name, str):
                raise TypeError("Malformed gateway routing interface")
            if not re.fullmatch(r"wg[0-9]+", name):
                continue
            destinations = row.get("destinationIp")
            if not isinstance(destinations, list) or not destinations or any(not isinstance(item, str) for item in destinations):
                raise ValueError("Malformed gateway WireGuard route destinations")
            for destination in destinations:
                ipaddress.ip_network(destination, strict=False)
            interfaces.setdefault(name, set()).update(destinations)
        return [{"name": name, "destinations": sorted(destinations)} for name, destinations in sorted(interfaces.items())]

    async def diagnose(self) -> dict:
        """Compare controller inventory with independently reported live gateway routes."""
        interfaces = await self.interfaces()
        peers = await self.peers()
        runtime = await self._runtime_interfaces()
        return {
            "controllerInterfaceCount": len(interfaces),
            "controllerPeerCount": len(peers),
            "gatewayWireGuardInterfaces": runtime,
            "controllerGatewayMismatch": bool(runtime) and not interfaces,
            "note": "Live routes identify gateway interfaces and destinations, not complete peer configuration or handshake status.",
        }

    async def show(self, kind: WireGuardKind, target: str, *, by_id=False) -> WireGuardRecord:
        _kind(kind)
        rows = await (self.interfaces() if kind is WireGuardKind.INTERFACE else self.peers())
        matches = [row for row in rows if row.id == target]
        if not matches and not by_id:
            matches = [row for row in rows if row.name == target]
        if len(matches) != 1:
            raise ValueError("Missing or ambiguous WireGuard resource; use an exact ID")
        return matches[0]

    async def _snapshot(self):
        interfaces, _ = await self._list(_ENDPOINTS[WireGuardKind.INTERFACE], kind=WireGuardKind.INTERFACE)
        peers, domain = await self._list(_ENDPOINTS[WireGuardKind.PEER], kind=WireGuardKind.PEER)
        if not interfaces and await self._runtime_interfaces():
            raise ValueError(
                "The gateway has live WireGuard routes but the controller lists no interfaces; "
                "changes are refused until the configuration mismatch is resolved. Use wireguard diagnose."
            )
        return {
            "context": [
                urlsplit(self._api._url)._replace(query="", fragment="", path="").geturl(),
                self._api._controller_id,
                self._site_id,
            ],
            "interface": sorted(interfaces, key=lambda r: r["id"]),
            "peer": sorted(peers, key=lambda r: r["id"]),
            "supportDomain": domain,
        }

    def _validate(self, kind, body, state, identity):
        others = [row for row in state[kind.value] if row["id"] != identity]
        if any(row["name"] == body["name"] for row in others):
            raise ValueError("WireGuard name already exists")
        if kind is WireGuardKind.INTERFACE:
            key = public_key(body["privateKey"])
            if any(
                row.get("localIp") == body["localIp"]
                or row.get("listenPort") == body["listenPort"]
                or (row.get("publicKey") or public_key(row.get("privateKey"))) == key
                for row in others
            ):
                raise ValueError("WireGuard local address, listen port or key already exists")
        else:
            if not any(row["id"] == body["interfaceId"] for row in state["interface"]):
                raise ValueError("WireGuard peer interface does not exist in this site")
            for row in others:
                if row.get("interfaceId") != body["interfaceId"]:
                    continue
                if row.get("publicKey") == body["publicKey"] or set(row.get("allowAddress", ())) & set(body["allowAddress"]):
                    raise ValueError("WireGuard peer key or allowed address already exists on this interface")

    async def preview_create(self, request) -> WireGuardPreview:
        state = await self._snapshot()
        if isinstance(request, WireGuardInterfaceCreate):
            kind, body = WireGuardKind.INTERFACE, interface_payload(request)
        elif isinstance(request, WireGuardPeerCreate):
            kind, body = WireGuardKind.PEER, peer_payload(request, support_domain=state["supportDomain"])
        else:
            raise TypeError("Expected a typed WireGuard create request")
        self._validate(kind, body, state, None)
        return WireGuardPreview("create", kind, None, _encode(body), _encode(state))

    async def preview_update(self, kind, identity, request) -> WireGuardPreview:
        _kind(kind)
        safe_id(identity)
        if (kind is WireGuardKind.INTERFACE and not isinstance(request, WireGuardInterfaceUpdate)) or (
            kind is WireGuardKind.PEER and not isinstance(request, WireGuardPeerUpdate)
        ):
            raise TypeError("WireGuard update kind does not match the request")
        state = await self._snapshot()
        saved = self._target(kind, identity, state)
        body = updated_payload(request, saved, support_domain=state["supportDomain"])
        self._validate(kind, body, state, identity)
        configuration = {
            k: v
            for k, v in saved.items()
            if k not in {"id", "siteId", "interfaceName"} and not (kind is WireGuardKind.INTERFACE and k == "publicKey")
        }
        return WireGuardPreview("update", kind, identity, _encode(body), _encode(state), _canonical(body) == _canonical(configuration))

    async def preview_delete(self, kind, identity) -> WireGuardPreview:
        _kind(kind)
        safe_id(identity)
        state = await self._snapshot()
        self._target(kind, identity, state)
        if kind is WireGuardKind.INTERFACE and any(row.get("interfaceId") == identity for row in state["peer"]):
            raise ValueError("Remove or reassign WireGuard peers before deleting their interface")
        return WireGuardPreview("delete", kind, identity, "null", _encode(state))

    @staticmethod
    def _target(kind, identity, state):
        matches = [row for row in state[kind.value] if row["id"] == identity]
        if len(matches) != 1:
            raise ValueError("Bound WireGuard resource ID is missing; no name fallback was attempted")
        return matches[0]

    async def create(self, request, *, expected=None) -> WireGuardRecord:
        return await self._apply(await self.preview_create(request), expected)

    async def update(self, kind, identity, request, *, expected=None) -> WireGuardRecord:
        return await self._apply(await self.preview_update(kind, identity, request), expected)

    async def delete(self, kind, identity, *, expected=None) -> None:
        await self._apply(await self.preview_delete(kind, identity), expected)

    async def _apply(self, preview, expected):
        if expected is not None and expected != preview:
            raise ValueError("WireGuard configuration changed since the inspected preview")
        before = json.loads(preview._snapshot_json)
        if preview.no_op:
            return WireGuardRecord(preview.kind, self._target(preview.kind, preview.identity, before))
        path = _ENDPOINTS[preview.kind]
        if preview.identity is not None:
            path += "/" + preview.identity
        method = {"create": "post", "update": "put", "delete": "delete"}[preview.operation]
        try:
            await self._api.request(method, self._api.format_url(path, self._site_id), json=preview.payload, retry_on_auth_failure=False)
            after = await self._snapshot()
            return self._verify(preview, before, after)
        except asyncio.CancelledError as exc:
            exc.add_note("WireGuard write may have been dispatched; inspect the controller before retrying.")
            raise
        except Exception:  # noqa: BLE001 - every post-dispatch failure leaves the result uncertain
            raise WireGuardWriteUncertain() from None

    def _verify(self, preview, before, after):
        kind = preview.kind.value
        old = {row["id"]: row for row in before[kind]}
        new = {row["id"]: row for row in after[kind]}
        if preview.operation == "create":
            additions = set(new) - set(old)
            if len(additions) != 1 or any(new.get(k) != v for k, v in old.items()):
                raise ValueError("WireGuard create result is ambiguous")
            identity = additions.pop()
        else:
            identity = preview.identity
            if set(new) != (set(old) - {identity} if preview.operation == "delete" else set(old)):
                raise ValueError("WireGuard resource set changed unexpectedly")
            if any(new.get(k) != v for k, v in old.items() if k != identity):
                raise ValueError("Unrelated WireGuard resources changed")
        other = "peer" if kind == "interface" else "interface"
        if before[other] != after[other] or before["supportDomain"] != after["supportDomain"]:
            raise ValueError("WireGuard dependencies changed during the write")
        if preview.operation == "delete":
            return None
        saved = _canonical({
            k: v
            for k, v in new[identity].items()
            if k not in {"id", "siteId", "interfaceName"} and not (preview.kind is WireGuardKind.INTERFACE and k == "publicKey")
        })
        body = _canonical(preview.payload)
        if saved != body:
            raise ValueError("Saved WireGuard configuration does not match the request")
        reported_key = new[identity].get("publicKey")
        if preview.kind is WireGuardKind.INTERFACE and reported_key is not None and reported_key != public_key(body["privateKey"]):
            raise ValueError("Saved WireGuard public key does not match its private key")
        return WireGuardRecord(preview.kind, new[identity])
