"""Synthetic controller journeys; these tests never connect to a gateway."""

import asyncio
from copy import deepcopy

import pytest
from test_wireguard import OTHER_PRIVATE, PRIVATE, PUBLIC


class Controller:
    _url = "https://omada.example"
    _controller_id = "controller-a"

    def __init__(self):
        self.interfaces = []
        self.routes = []
        self.peers = []
        self.calls = []
        self.failure = None
        self.save = True

    def format_url(self, path, site):
        return f"https://omada.example/controller-a/api/v2/sites/{site}/{path}"

    async def request(self, method, url, params=None, json=None, **kwargs):
        self.calls.append((method, url, deepcopy(json), kwargs))
        peer = "/wireguard/peer" in url
        rows = self.peers if peer else self.interfaces
        if method == "get":
            if "insight/routing/gateway" in url:
                return {"totalRows": len(self.routes), "currentPage": 1, "currentSize": 100, "data": deepcopy(self.routes)}
            if "insight/" in url:
                return {"totalRows": 0, "currentPage": 1, "currentSize": 100, "data": []}
            return {"totalRows": len(rows), "currentPage": 1, "currentSize": 100, "data": deepcopy(rows), "supportDomain": True}
        assert kwargs.get("retry_on_auth_failure") is False, "VPN writes must not be transparently redispatched"
        if self.failure:
            raise self.failure
        if self.save:
            if method == "post":
                rows.append(dict(json, id="new-peer" if peer else "new-interface"))
            else:
                identity = url.rsplit("/", 1)[-1]
                if method == "put":
                    rows[:] = [dict(json, id=identity) if row["id"] == identity else row for row in rows]
                elif method == "delete":
                    rows[:] = [row for row in rows if row["id"] != identity]
        return {"errorCode": 0}


def run(coro):
    return asyncio.run(coro)


def setup_client():
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate, interface_payload
    from tplink_omada_client.wireguard_client import WireGuardClient

    api = Controller()
    api.interfaces = [dict(interface_payload(WireGuardInterfaceCreate("remote", "10.90.0.1", PRIVATE)), id="wg-a")]
    return api, WireGuardClient(api, "site-a")


def test_create_preview_is_read_only_then_create_verifies_peer():
    from tplink_omada_client.wireguard import WireGuardPeerCreate

    api, client = setup_client()
    request = WireGuardPeerCreate("alice", "wg-a", PUBLIC, ("10.90.0.2/32",))
    preview = run(client.preview_create(request))
    assert all(call[0] == "get" for call in api.calls)
    record = run(client.create(request, expected=preview))
    assert record.id == "new-peer"
    assert api.peers[0]["allowAddress"] == ["10.90.0.2/32"]
    assert [method for method, *_ in api.calls].count("post") == 1


def test_preview_drift_refuses_all_writes():
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate

    api, client = setup_client()
    request = WireGuardInterfaceCreate("other", "10.91.0.1", OTHER_PRIVATE, listen_port=51821)
    preview = run(client.preview_create(request))
    api.interfaces[0]["status"] = False
    with pytest.raises(ValueError, match="changed"):
        run(client.create(request, expected=preview))
    assert all(method == "get" for method, *_ in api.calls)


def test_update_disable_noop_and_delete_preserve_resource_identity():
    from tplink_omada_client.wireguard import WireGuardInterfaceUpdate, WireGuardKind

    api, client = setup_client()
    record = run(client.update(WireGuardKind.INTERFACE, "wg-a", WireGuardInterfaceUpdate(enabled=False)))
    assert record.raw_data["status"] is False
    assert record.raw_data["privateKey"] == PRIVATE
    api.calls.clear()
    run(client.update(WireGuardKind.INTERFACE, "wg-a", WireGuardInterfaceUpdate(enabled=False)))
    assert all(method == "get" for method, *_ in api.calls)
    run(client.delete(WireGuardKind.INTERFACE, "wg-a"))
    assert api.interfaces == []


def test_parent_with_peers_cannot_be_deleted_implicitly():
    from tplink_omada_client.wireguard import WireGuardKind

    api, client = setup_client()
    api.peers = [
        {"id": "peer-a", "name": "alice", "interfaceId": "wg-a", "publicKey": PUBLIC, "allowAddress": ["10.90.0.2/32"], "status": True}
    ]
    with pytest.raises(ValueError, match="peer"):
        run(client.delete(WireGuardKind.INTERFACE, "wg-a"))
    assert all(method == "get" for method, *_ in api.calls)


@pytest.mark.parametrize(
    "changes", [{"publicKey": PUBLIC, "allowAddress": ["10.90.0.3/32"]}, {"publicKey": None, "allowAddress": ["10.90.0.2/32"]}]
)
def test_duplicate_peer_key_or_tunnel_address_is_refused(changes):
    from tplink_omada_client.wireguard import WireGuardPeerCreate, public_key

    api, client = setup_client()
    api.peers = [
        {
            "id": "peer-a",
            "name": "existing",
            "interfaceId": "wg-a",
            "status": True,
            "publicKey": changes["publicKey"] or public_key(OTHER_PRIVATE),
            "allowAddress": changes["allowAddress"],
        }
    ]
    with pytest.raises(ValueError, match="already|duplicate"):
        run(client.create(WireGuardPeerCreate("alice", "wg-a", PUBLIC, ("10.90.0.2/32",))))
    assert all(method == "get" for method, *_ in api.calls)


@pytest.mark.parametrize("failure", ["timeout", "unverified"])
def test_write_failures_never_report_success_or_retry(failure):
    from tplink_omada_client.wireguard import WireGuardInterfaceUpdate, WireGuardKind
    from tplink_omada_client.wireguard_client import WireGuardWriteUncertain

    api, client = setup_client()
    api.failure = TimeoutError(PRIVATE) if failure == "timeout" else None
    api.save = False
    with pytest.raises(WireGuardWriteUncertain) as exc:
        run(client.update(WireGuardKind.INTERFACE, "wg-a", WireGuardInterfaceUpdate(enabled=False)))
    assert PRIVATE not in str(exc.value)
    assert [method for method, *_ in api.calls].count("put") == 1


def test_inventory_reconciles_all_pages_and_rejects_duplicate_ids():
    from tplink_omada_client.wireguard import WireGuardKind
    from tplink_omada_client.wireguard_client import WireGuardClient

    class Paged(Controller):
        async def request(self, method, url, params=None, **kwargs):
            page = params["currentPage"]
            return {
                "totalRows": 2,
                "currentPage": page,
                "currentSize": 1,
                "data": [{"id": f"wg-{page}", "name": f"vpn-{page}", "status": True}],
            }

    rows = run(WireGuardClient(Paged(), "site-a").interfaces())
    assert [row.id for row in rows] == ["wg-1", "wg-2"]

    class Duplicate(Paged):
        async def request(self, *args, **kwargs):
            response = await super().request(*args, **kwargs)
            response["data"][0]["id"] = "same"
            return response

    with pytest.raises(ValueError, match="duplicate|Duplicate"):
        run(WireGuardClient(Duplicate(), "site-a").interfaces())
    with pytest.raises(ValueError):
        run(WireGuardClient(Paged(), "site-a").show(WireGuardKind.INTERFACE, "gone"))


def test_authenticated_transport_does_not_retry_wireguard_after_session_expiry():
    import time

    from test_omadaapiconnection import FakeResponse, FakeSession

    from tplink_omada_client.exceptions import LoginSessionClosed
    from tplink_omada_client.omadaapiconnection import OmadaApiConnection

    session = FakeSession([FakeResponse("text/html")])
    connection = OmadaApiConnection("https://omada.example", "user", "pass", session)
    connection._csrf_token = "token"
    connection._last_logon = time.time()
    with pytest.raises(LoginSessionClosed):
        run(connection.request("post", "https://omada.example/peer", retry_on_auth_failure=False))
    assert len(session.requests) == 1


def test_clearing_optional_peer_fields_must_be_confirmed_in_saved_state():
    from tplink_omada_client.wireguard import WireGuardKind, WireGuardPeerCreate, WireGuardPeerUpdate, peer_payload
    from tplink_omada_client.wireguard_client import WireGuardWriteUncertain

    api, client = setup_client()
    api.peers = [
        dict(
            peer_payload(WireGuardPeerCreate("alice", "wg-a", PUBLIC, ("10.90.0.2/32",), preshared_key=PRIVATE), support_domain=True),
            id="peer-a",
        )
    ]
    original = api.request

    async def keep_omitted_secret(method, url, **kwargs):
        result = await original(method, url, **kwargs)
        if method == "put":
            api.peers[0]["presharedKey"] = PRIVATE
        return result

    api.request = keep_omitted_secret
    with pytest.raises(WireGuardWriteUncertain):
        run(client.update(WireGuardKind.PEER, "peer-a", WireGuardPeerUpdate(preshared_key="")))


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["put", "PUT", "delete", "DELETE"])
async def test_no_retry_transport_dispatches_once_after_socket_disconnect(aiohttp_server, method):
    import time

    from aiohttp import ClientSession, web

    from tplink_omada_client.exceptions import OmadaClientException
    from tplink_omada_client.omadaapiconnection import OmadaApiConnection

    calls = []

    async def disconnected(request):
        calls.append(request.method)
        request.transport.close()
        return web.Response()

    app = web.Application()
    app.router.add_route("*", "/wg", disconnected)
    server = await aiohttp_server(app)
    async with ClientSession() as session:
        connection = OmadaApiConnection(str(server.make_url("/")), "user", "password", session)
        connection._csrf_token = "token"
        connection._last_logon = time.time()
        with pytest.raises(OmadaClientException):
            await connection.request(method, str(server.make_url("/wg")), retry_on_auth_failure=False)
    assert calls == [method.upper()]


@pytest.mark.asyncio
async def test_no_retry_transport_does_not_follow_write_redirects(aiohttp_server):
    import time

    from aiohttp import ClientSession, web

    from tplink_omada_client.exceptions import OmadaClientException
    from tplink_omada_client.omadaapiconnection import OmadaApiConnection

    calls = []

    async def redirected(request):
        calls.append(request.path)
        if request.path == "/wg":
            raise web.HTTPTemporaryRedirect("/again")
        return web.json_response({"errorCode": 0})

    app = web.Application()
    app.router.add_route("*", "/{path}", redirected)
    server = await aiohttp_server(app)
    async with ClientSession() as session:
        connection = OmadaApiConnection(str(server.make_url("/")), "user", "password", session)
        connection._csrf_token = "token"
        connection._last_logon = time.time()
        with pytest.raises(OmadaClientException):
            await connection.request("put", str(server.make_url("/wg")), retry_on_auth_failure=False)
    assert calls == ["/wg"]


def test_interface_key_rotation_verifies_reported_public_key():
    from tplink_omada_client.wireguard import WireGuardInterfaceUpdate, WireGuardKind
    from tplink_omada_client.wireguard_client import WireGuardWriteUncertain

    api, client = setup_client()
    original = api.request

    async def keep_old_public_key(method, url, **kwargs):
        result = await original(method, url, **kwargs)
        if method == "put":
            api.interfaces[0]["publicKey"] = PUBLIC
        return result

    api.request = keep_old_public_key
    with pytest.raises(WireGuardWriteUncertain):
        run(client.update(WireGuardKind.INTERFACE, "wg-a", WireGuardInterfaceUpdate(private_key=OTHER_PRIVATE)))


def test_diagnose_distinguishes_live_gateway_routes_from_empty_controller():
    api, client = setup_client()
    api.interfaces = []
    api.routes = [
        {"id": 5, "interfaceName": "wg1998973948", "destinationIp": ["192.169.90.2"], "nextHop": "0.0.0.0"},
        {"id": 6, "interfaceName": "wg1998973948", "destinationIp": ["192.169.90.10"], "nextHop": "0.0.0.0"},
        {"id": 1, "interfaceName": "WAN", "destinationIp": ["0.0.0.0/0"], "nextHop": "192.168.100.1"},
    ]
    report = run(client.diagnose())
    assert report["controllerInterfaceCount"] == 0
    assert report["controllerPeerCount"] == 0
    assert report["controllerGatewayMismatch"] is True
    assert report["gatewayWireGuardInterfaces"] == [{"name": "wg1998973948", "destinations": ["192.169.90.10", "192.169.90.2"]}]
    assert all(call[0] == "get" for call in api.calls)


def test_create_refuses_empty_controller_with_live_wireguard_routes():
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate

    api, client = setup_client()
    api.interfaces = []
    api.routes = [{"id": 1, "interfaceName": "wg1998973948", "destinationIp": ["192.169.90.2"]}]
    with pytest.raises(ValueError, match="gateway.*controller"):
        run(client.create(WireGuardInterfaceCreate("replacement", "192.169.90.1", PRIVATE)))
    assert all(call[0] == "get" for call in api.calls)


def test_first_interface_create_still_works_when_both_inventories_are_empty():
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate

    api, client = setup_client()
    api.interfaces = []
    record = run(client.create(WireGuardInterfaceCreate("new", "192.169.90.1", PRIVATE)))
    assert record.name == "new"
    assert [call[0] for call in api.calls].count("post") == 1
