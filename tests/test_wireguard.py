"""WireGuard user-visible validation, redaction and local configuration behavior."""

import base64
import json

import pytest

PRIVATE = base64.b64encode(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
PUBLIC = base64.b64encode(bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")).decode()
OTHER_PRIVATE = base64.b64encode(bytes(range(32))).decode()


def test_public_key_derivation_matches_rfc7748():
    from tplink_omada_client.wireguard import public_key

    assert public_key(PRIVATE) == PUBLIC


@pytest.mark.parametrize("value", ["", "secret", base64.b64encode(b"x" * 31).decode(), base64.b64encode(bytes(32)).decode()])
def test_invalid_keys_raise_without_echoing_input(value):
    from tplink_omada_client.wireguard import public_key

    with pytest.raises(ValueError) as exc:
        public_key(value)
    assert "secret" not in str(exc.value)
    assert "x" * 10 not in str(exc.value)


def test_generated_keys_are_distinct_and_valid():
    from tplink_omada_client.wireguard import generate_private_key, public_key

    one, two = generate_private_key(), generate_private_key()
    assert one != two
    assert len(base64.b64decode(public_key(one))) == 32


def test_interface_request_redacts_private_key():
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate, interface_payload, redact

    request = WireGuardInterfaceCreate("remote", "10.90.0.1", PRIVATE)
    body = interface_payload(request)
    assert body == {"name": "remote", "localIp": "10.90.0.1", "privateKey": PRIVATE, "mtu": 1420, "listenPort": 51820, "status": True}
    assert PRIVATE not in repr(request)
    assert PRIVATE not in json.dumps(redact(body))


@pytest.mark.parametrize(
    "changes", [{"local_ip": "10.90.0.1/24"}, {"mtu": 1500}, {"listen_port": 0}, {"enabled": 1}, {"name": "x\n[Peer]"}, {"local_ip": "::1"}]
)
def test_interface_rejects_invalid_configuration(changes):
    from tplink_omada_client.wireguard import WireGuardInterfaceCreate, interface_payload

    values = {"name": "remote", "local_ip": "10.90.0.1", "private_key": PRIVATE}
    values.update(changes)
    with pytest.raises((TypeError, ValueError)):
        interface_payload(WireGuardInterfaceCreate(**values))


def test_peer_endpoint_and_routes_are_validated():
    from tplink_omada_client.wireguard import WireGuardPeerCreate, peer_payload

    request = WireGuardPeerCreate("alice", "wg-a", PUBLIC, ("10.90.0.2/32",), endpoint="vpn.example.org", endpoint_port=51820)
    with pytest.raises(ValueError, match="domain"):
        peer_payload(request, support_domain=False)
    body = peer_payload(request, support_domain=True)
    assert body["allowAddress"] == ["10.90.0.2/32"]
    assert body["endPoint"] == "vpn.example.org"
    assert body["endPointPort"] == 51820


@pytest.mark.parametrize(
    "changes",
    [
        {"allowed_addresses": ()},
        {"allowed_addresses": ("bad",)},
        {"endpoint": "192.0.2.1"},
        {"endpoint_port": 51820},
        {"keepalive": -1},
        {"allowed_addresses": ("10.90.0.2/32", "10.90.0.2/32")},
    ],
)
def test_peer_rejects_incomplete_or_invalid_configuration(changes):
    from tplink_omada_client.wireguard import WireGuardPeerCreate, peer_payload

    values = {"name": "alice", "interface_id": "wg-a", "public_key": PUBLIC, "allowed_addresses": ("10.90.0.2/32",)}
    values.update(changes)
    with pytest.raises((ValueError, TypeError)):
        peer_payload(WireGuardPeerCreate(**values), support_domain=True)


def test_client_export_uses_explicit_destination_routes_and_matching_key():
    from tplink_omada_client.wireguard import client_configuration

    interface = {"id": "wg-a", "name": "remote", "localIp": "10.90.0.1", "publicKey": PUBLIC, "listenPort": 51820, "mtu": 1420}
    peer = {"id": "peer-a", "interfaceId": "wg-a", "publicKey": PUBLIC, "allowAddress": ["10.90.0.2/32"], "keepAlive": 25}
    config = client_configuration(
        interface,
        peer,
        private_key=PRIVATE,
        endpoint="vpn.example.org",
        routes=("192.168.20.0/24",),
        address="10.90.0.2/32",
        dns=("192.168.20.1",),
    )
    assert "Address = 10.90.0.2/32" in config
    assert "AllowedIPs = 192.168.20.0/24" in config
    assert "Endpoint = vpn.example.org:51820" in config
    assert "DNS = 192.168.20.1" in config
    with pytest.raises(ValueError, match="match"):
        client_configuration(
            interface, peer, private_key=OTHER_PRIVATE, endpoint="vpn.example.org", routes=("0.0.0.0/0",), address="10.90.0.2/32"
        )
    with pytest.raises(ValueError, match="address"):
        client_configuration(
            interface, peer, private_key=PRIVATE, endpoint="vpn.example.org", routes=("0.0.0.0/0",), address="10.90.0.3/32"
        )
