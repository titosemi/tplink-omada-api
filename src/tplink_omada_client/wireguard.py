"""WireGuard interface/peer values, validation and local client configuration."""

import base64
import binascii
import copy
import ipaddress
import re
import secrets
from dataclasses import asdict, dataclass, field
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


class WireGuardKind(StrEnum):
    INTERFACE = "interface"
    PEER = "peer"


def safe_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value):
        raise ValueError("Invalid WireGuard resource ID")
    return value


def _key(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != value:
            raise ValueError
        return decoded
    except (ValueError, TypeError, binascii.Error):
        raise ValueError("WireGuard keys must be canonical base64 encoding of 32 nonzero bytes") from None


def public_key(private_key: str) -> str:
    return base64.b64encode(X25519PrivateKey.from_private_bytes(_key(private_key)).public_key().public_bytes_raw()).decode()


def generate_private_key() -> str:
    value = bytearray(secrets.token_bytes(32))
    value[0] &= 248
    value[31] = (value[31] & 127) | 64
    return base64.b64encode(value).decode()


def redact(value):
    """Detach normal output while removing all nested private/preshared keys."""
    if isinstance(value, dict):
        return {key: "[redacted]" if key.lower() in {"privatekey", "presharedkey"} else redact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


@dataclass(frozen=True)
class WireGuardRecord:
    kind: WireGuardKind
    _data: dict = field(repr=False)

    def __post_init__(self):
        object.__setattr__(self, "_data", copy.deepcopy(self._data))

    @property
    def id(self) -> str:
        return self._data["id"]

    @property
    def name(self) -> str:
        return self._data["name"]

    @property
    def raw_data(self) -> dict:
        """Explicit access to controller fields, potentially including secret keys."""
        return copy.deepcopy(self._data)

    @property
    def data(self) -> dict:
        return redact(self._data)


@dataclass(frozen=True)
class WireGuardInterfaceCreate:
    name: str
    local_ip: str
    private_key: str = field(repr=False)
    mtu: int = 1420
    listen_port: int = 51820
    enabled: bool = True


@dataclass(frozen=True)
class WireGuardInterfaceUpdate:
    name: str | None = None
    local_ip: str | None = None
    private_key: str | None = field(default=None, repr=False)
    mtu: int | None = None
    listen_port: int | None = None
    enabled: bool | None = None


@dataclass(frozen=True)
class WireGuardPeerCreate:
    name: str
    interface_id: str
    public_key: str
    allowed_addresses: tuple[str, ...]
    endpoint: str = ""
    endpoint_port: int | None = None
    preshared_key: str = field(default="", repr=False)
    keepalive: int = 25
    comment: str = ""
    enabled: bool = True

    def __post_init__(self):
        object.__setattr__(self, "allowed_addresses", tuple(self.allowed_addresses))


@dataclass(frozen=True)
class WireGuardPeerUpdate:
    name: str | None = None
    interface_id: str | None = None
    public_key: str | None = None
    allowed_addresses: tuple[str, ...] | None = None
    endpoint: str | None = None
    endpoint_port: int | None = None
    preshared_key: str | None = field(default=None, repr=False)
    keepalive: int | None = None
    comment: str | None = None
    enabled: bool | None = None

    def __post_init__(self):
        if self.allowed_addresses is not None:
            object.__setattr__(self, "allowed_addresses", tuple(self.allowed_addresses))


_INTERFACE_FIELDS = {
    "name": "name",
    "local_ip": "localIp",
    "private_key": "privateKey",
    "mtu": "mtu",
    "listen_port": "listenPort",
    "enabled": "status",
}
_PEER_FIELDS = {
    "name": "name",
    "interface_id": "interfaceId",
    "public_key": "publicKey",
    "allowed_addresses": "allowAddress",
    "endpoint": "endPoint",
    "endpoint_port": "endPointPort",
    "preshared_key": "presharedKey",
    "keepalive": "keepAlive",
    "comment": "comment",
    "enabled": "status",
}


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"WireGuard number must be between {minimum} and {maximum}")
    return value


def _text(value, maximum, *, required=False):
    if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value) or len(value) > maximum:
        raise ValueError("Invalid WireGuard text field")
    if required and (not value.strip() or value != value.strip()):
        raise ValueError("WireGuard name must be nonblank without surrounding whitespace")
    return value


def _ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ValueError, TypeError):
        raise ValueError("Expected a WireGuard IPv4 address without a prefix") from None


def _networks(values):
    try:
        if isinstance(values, str) or not values:
            raise ValueError
        networks = [str(ipaddress.IPv4Network(v, strict=False)) for v in values]
        if len(set(networks)) != len(networks):
            raise ValueError
        return networks
    except (ValueError, TypeError):
        raise ValueError("Expected distinct WireGuard IPv4 CIDR addresses") from None


def _endpoint(value, support_domain):
    if not isinstance(value, str) or not value:
        raise ValueError("Invalid WireGuard endpoint")
    try:
        return _ipv4(value)
    except ValueError:
        if (
            not support_domain
            or len(value) > 253
            or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in value.rstrip(".").split("."))
        ):
            raise ValueError("Invalid endpoint or controller does not support domain endpoints") from None
        return value


def _enabled(value):
    if type(value) is not bool:
        raise TypeError("WireGuard status must be a boolean")
    return value


def interface_payload(request: WireGuardInterfaceCreate) -> dict:
    if not isinstance(request, WireGuardInterfaceCreate):
        raise TypeError("Expected a typed WireGuard interface request")
    _key(request.private_key)
    return {
        "name": _text(request.name, 64, required=True),
        "localIp": _ipv4(request.local_ip),
        "privateKey": request.private_key,
        "mtu": _integer(request.mtu, 576, 1440),
        "listenPort": _integer(request.listen_port, 1, 65535),
        "status": _enabled(request.enabled),
    }


def peer_payload(request: WireGuardPeerCreate, *, support_domain: bool) -> dict:
    if not isinstance(request, WireGuardPeerCreate):
        raise TypeError("Expected a typed WireGuard peer request")
    _key(request.public_key)
    body = {
        "name": _text(request.name, 64, required=True),
        "interfaceId": safe_id(request.interface_id),
        "publicKey": request.public_key,
        "allowAddress": _networks(request.allowed_addresses),
        "keepAlive": _integer(request.keepalive, 0, 65535),
        "status": _enabled(request.enabled),
    }
    if bool(request.endpoint) != (request.endpoint_port is not None):
        raise ValueError("WireGuard endpoint and port must be supplied together")
    if request.endpoint:
        body.update(endPoint=_endpoint(request.endpoint, support_domain), endPointPort=_integer(request.endpoint_port, 1, 65535))
    if request.preshared_key:
        _key(request.preshared_key)
        body["presharedKey"] = request.preshared_key
    comment = _text(request.comment, 128)
    if comment:
        body["comment"] = comment
    return body


def updated_payload(request, saved, *, support_domain):
    """Rebuild only the evidenced editor fields; refuse unknown saved conditions."""
    interface = isinstance(request, WireGuardInterfaceUpdate)
    if not interface and not isinstance(request, WireGuardPeerUpdate):
        raise TypeError("Expected a typed WireGuard update")
    fields = _INTERFACE_FIELDS if interface else _PEER_FIELDS
    metadata = {"id", "siteId"} | ({"publicKey"} if interface else {"interfaceName"})
    if saved.keys() - set(fields.values()) - metadata:
        raise ValueError("Unknown WireGuard fields cannot be preserved safely")
    values = {name: saved[key] for name, key in fields.items() if key in saved}
    values.update({name: value for name, value in asdict(request).items() if value is not None})
    if not interface and request.endpoint == "":
        values["endpoint_port"] = None
    try:
        return (
            interface_payload(WireGuardInterfaceCreate(**values))
            if interface
            else peer_payload(WireGuardPeerCreate(**values), support_domain=support_domain)
        )
    except TypeError:
        raise ValueError("Saved WireGuard configuration is incomplete or malformed") from None


def client_configuration(interface, peer, *, private_key, endpoint, routes, address, dns=()):
    """Render explicit client routes; the peer's allowed source addresses are a separate policy."""
    if peer.get("interfaceId") != interface.get("id"):
        raise ValueError("WireGuard peer belongs to a different interface")
    if public_key(private_key) != peer.get("publicKey"):
        raise ValueError("Client private key does not match the selected peer")
    try:
        local = ipaddress.IPv4Interface(address)
        if not any(local.ip in ipaddress.IPv4Network(cidr, strict=False) for cidr in peer["allowAddress"]):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise ValueError("Client address is not allowed by the selected peer") from None
    server_key = interface.get("publicKey") or public_key(interface.get("privateKey"))
    _key(server_key)
    host = _endpoint(endpoint, True)
    port = _integer(interface["listenPort"], 1, 65535)
    lines = ["[Interface]", f"PrivateKey = {private_key}", f"Address = {local}"]
    if dns:
        lines.append("DNS = " + ", ".join(_ipv4(value) for value in dns))
    if interface.get("mtu") is not None:
        lines.append(f"MTU = {_integer(interface['mtu'], 576, 1440)}")
    lines += ["", "[Peer]", f"PublicKey = {server_key}", f"Endpoint = {host}:{port}", "AllowedIPs = " + ", ".join(_networks(routes))]
    if peer.get("presharedKey"):
        _key(peer["presharedKey"])
        lines.append("PresharedKey = " + peer["presharedKey"])
    lines.append(f"PersistentKeepalive = {_integer(peer.get('keepAlive', 25), 0, 65535)}")
    return "\n".join(lines) + "\n"
