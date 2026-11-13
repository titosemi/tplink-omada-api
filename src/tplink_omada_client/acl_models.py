"""Immutable, detached scope and inventory values for ACL management."""

import json
import re
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .networks import EapAcl, GatewayAcl, SwitchAcl


class AclFamily(IntEnum):
    """Controller family discriminator; indexes are scoped to this family/site."""

    GATEWAY = 0
    SWITCH = 1
    EAP = 2


def _safe_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value):
        raise ValueError("Unsafe or missing ACL resource identifier")
    return value


def _encode(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


@dataclass(frozen=True)
class AclIdentity:
    """A rule ID never stands in for its family or owning site context."""

    family: AclFamily
    id: str


@dataclass(frozen=True)
class AclContext:
    """Non-secret controller/site scope, not a portable approval token."""

    controller: str
    controller_id: str
    site_id: str

    @classmethod
    def from_connection(cls, api, site_id: str) -> "AclContext":
        parts = urlsplit(api._url)
        host = parts.hostname
        if not host or parts.scheme not in {"http", "https"}:
            raise ValueError("Invalid ACL controller endpoint")
        host = f"[{host}]" if ":" in host else host
        endpoint = f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port is not None else "")
        return cls(endpoint, _safe_id(api._controller_id), _safe_id(site_id))


@dataclass(frozen=True)
class AclSnapshot:
    """Complete inventory; accessors return copies, never aliases to the preimage."""

    context: AclContext
    family: AclFamily
    _rules_json: tuple[str, ...] = field(repr=False)
    _metadata_json: str = field(repr=False)

    @classmethod
    def from_data(cls, context: AclContext, family: AclFamily, rules: list[dict], metadata: dict) -> "AclSnapshot":
        return cls(context, family, tuple(_encode(row) for row in rules), _encode(metadata))

    @property
    def rules(self) -> "tuple[GatewayAcl | SwitchAcl | EapAcl, ...]":
        from .networks import EapAcl, GatewayAcl, SwitchAcl

        model = {AclFamily.GATEWAY: GatewayAcl, AclFamily.SWITCH: SwitchAcl, AclFamily.EAP: EapAcl}[self.family]
        return tuple(model(json.loads(row)) for row in self._rules_json)

    @property
    def capabilities(self) -> dict[str, Any]:
        """Retain vendor metadata including unknown future capabilities."""
        return json.loads(self._metadata_json)


class ReferenceKind(StrEnum):
    """Distinct resource namespaces; group subtypes remain independently bound."""

    NETWORK = "network"
    GROUP = "group"
    SSID = "ssid"
    WAN = "wan"
    VPN = "vpn"
    SCHEDULE = "schedule"
    SWITCH = "switch"
    STACK = "stack"
    COUNTRY = "country"


@dataclass(frozen=True)
class AclReference:
    """Read-only resource observation; not accepted as a write payload."""

    kind: ReferenceKind
    id: str
    site_id: str
    _data_json: str = field(repr=False)
    group_type: int | None = None
    wlan_id: str | None = None

    @classmethod
    def from_data(cls, context: AclContext, kind: ReferenceKind, identity: object, data: dict,
                  *, group_type: int | None = None, wlan_id: str | None = None) -> "AclReference":
        if not isinstance(identity, str) or not identity.strip():
            raise ValueError("Missing ACL reference identity")
        if data.get("siteId", context.site_id) != context.site_id:
            raise ValueError("ACL reference belongs to another site")
        return cls(kind, identity, context.site_id, _encode(data), group_type, wlan_id)

    @property
    def data(self) -> dict[str, Any]:
        """Detached schema/membership data, never an alias into a preview."""
        return json.loads(self._data_json)


@dataclass(frozen=True)
class AclReferences:
    """Complete same-site typed catalog, including nested wireless/stack scopes."""

    context: AclContext
    family: AclFamily
    entries: tuple[AclReference, ...]
    _metadata_json: str = field(default="{}", repr=False)

    def __post_init__(self):
        object.__setattr__(self, "entries", tuple(self.entries))
        seen = set()
        for entry in self.entries:
            key = (entry.kind, entry.group_type, entry.id)
            if entry.site_id != self.context.site_id or key in seen:
                raise ValueError("Duplicate or cross-site ACL reference identity")
            seen.add(key)

    @property
    def metadata(self) -> dict[str, Any]:
        """Detached supporting capability/dialect observations."""
        return json.loads(self._metadata_json)

    def find(self, kind: ReferenceKind, identity: str, *, group_type: int | None = None) -> AclReference:
        """Require the resource namespace and, for groups, its exact subtype."""
        if not isinstance(kind, ReferenceKind):
            raise TypeError("Expected a named ACL reference kind")
        if kind is ReferenceKind.GROUP and type(group_type) is not int:
            raise ValueError("An explicit group kind is required")
        matches = [entry for entry in self.entries if (entry.kind, entry.group_type, entry.id) == (kind, group_type, identity)]
        if len(matches) != 1:
            raise ValueError("Missing or ambiguous ACL reference in the required namespace")
        return matches[0]


class AclPolicy(IntEnum):
    """Explicit packet action; no default deny/permit is inferred."""

    DENY = 0
    PERMIT = 1


class SelectorKind(IntEnum):
    """Current UI discriminators, distinct from referenced group kinds."""

    NETWORK = 0
    IP_GROUP = 1
    IP_PORT_GROUP = 2
    MAC_GROUP = 3
    SSID = 4
    MANAGEMENT = 5
    IPV6_GROUP = 6
    IPV6_PORT_GROUP = 7
    COUNTRY = 8
    COUNTRY_GROUP = 9
    DOMAIN = 10
    NOT_NETWORK = 11
    NOT_IP_GROUP = 12
    NOT_IP_PORT_GROUP = 13
    NOT_IPV6_GROUP = 14
    NOT_IPV6_PORT_GROUP = 15


def _detach_collections(request, *names: str) -> None:
    for name in names:
        value = getattr(request, name)
        if value is not None:
            object.__setattr__(request, name, tuple(value))


@dataclass(frozen=True)
class AclSelector:
    kind: SelectorKind
    ids: tuple[str, ...]

    def __post_init__(self):
        _detach_collections(self, "ids")


@dataclass(frozen=True)
class GatewayDirection:
    lan_to_lan: bool = False
    lan_to_wan: bool = False
    wan_in_ids: tuple[str, ...] = ()
    vpn_in_ids: tuple[str, ...] = ()

    def __post_init__(self):
        _detach_collections(self, "wan_in_ids", "vpn_in_ids")


@dataclass(frozen=True)
class GatewayStates:
    new: bool = False
    established: bool = False
    invalid: bool = False
    related: bool = False


@dataclass(frozen=True)
class EtherType:
    enabled: bool = False
    value: str | None = None


@dataclass(frozen=True)
class AllPortsBinding:
    """Explicit choice to attach to all controller-supported switch ports."""

    @property
    def mode(self) -> int:
        return 0


@dataclass(frozen=True)
class SwitchPortBinding:
    """Ordinary numeric ports and standard stack ports are not interchangeable."""

    mac: str
    port_ids: tuple[int, ...] = ()
    lag_ids: tuple[int, ...] = ()
    stack_id: str | None = None
    standard_port_ids: tuple[str, ...] = ()

    def __post_init__(self):
        for name in ("port_ids", "lag_ids", "standard_port_ids"):
            object.__setattr__(self, name, tuple(getattr(self, name)))


@dataclass(frozen=True)
class CustomPortsBinding:
    ports: tuple[SwitchPortBinding, ...]

    def __post_init__(self):
        object.__setattr__(self, "ports", tuple(self.ports))

    @property
    def mode(self) -> int:
        return 1


@dataclass(frozen=True)
class VlanBinding:
    """None selects all switches; an explicit device tuple selects mode3."""

    network_id: str
    bridge_vlan: int | None = None
    switches: tuple[str, ...] | None = None
    stacks: tuple[str, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "stacks", tuple(self.stacks))
        if self.switches is not None:
            object.__setattr__(self, "switches", tuple(self.switches))

    @property
    def mode(self) -> int:
        return 2 if self.switches is None and not self.stacks else 3


type SwitchBinding = AllPortsBinding | CustomPortsBinding | VlanBinding


@dataclass(frozen=True)
class GatewayAclCreate:
    name: str
    policy: AclPolicy
    protocols: tuple[int, ...]
    source: AclSelector
    destination: AclSelector
    direction: GatewayDirection
    enabled: bool = True
    bi_directional: bool = False
    state_mode: int = 0
    states: GatewayStates | None = None
    schedule_id: str | None = None
    syslog: bool = False
    ipsec: int | None = None

    def __post_init__(self):
        _detach_collections(self, "protocols")


@dataclass(frozen=True)
class SwitchAclCreate:
    name: str
    policy: AclPolicy
    protocols: tuple[int, ...]
    source: AclSelector
    destination: AclSelector
    binding: SwitchBinding
    enabled: bool = True
    bi_directional: bool = False
    ether_type: EtherType = EtherType()
    schedule_id: str | None = None

    def __post_init__(self):
        _detach_collections(self, "protocols")


@dataclass(frozen=True)
class EapAclCreate:
    name: str
    policy: AclPolicy
    protocols: tuple[int, ...]
    source: AclSelector
    destination: AclSelector
    enabled: bool = True

    def __post_init__(self):
        _detach_collections(self, "protocols")


type AclCreate = GatewayAclCreate | SwitchAclCreate | EapAclCreate


@dataclass(frozen=True)
class GatewayAclUpdate:
    name: str | None = None
    policy: AclPolicy | None = None
    protocols: tuple[int, ...] | None = None
    source: AclSelector | None = None
    destination: AclSelector | None = None
    direction: GatewayDirection | None = None
    enabled: bool | None = None
    state_mode: int | None = None
    states: GatewayStates | None = None
    schedule_id: str | None = None
    syslog: bool | None = None
    ipsec: int | None = None

    def __post_init__(self):
        _detach_collections(self, "protocols")


@dataclass(frozen=True)
class SwitchAclUpdate:
    name: str | None = None
    policy: AclPolicy | None = None
    protocols: tuple[int, ...] | None = None
    source: AclSelector | None = None
    destination: AclSelector | None = None
    binding: SwitchBinding | None = None
    enabled: bool | None = None
    ether_type: EtherType | None = None
    schedule_id: str | None = None

    def __post_init__(self):
        _detach_collections(self, "protocols")


@dataclass(frozen=True)
class EapAclUpdate:
    """None preserves an observed value; false and empty remain explicit."""

    name: str | None = None
    policy: AclPolicy | None = None
    protocols: tuple[int, ...] | None = None
    source: AclSelector | None = None
    destination: AclSelector | None = None
    enabled: bool | None = None

    def __post_init__(self):
        _detach_collections(self, "protocols")


type AclUpdate = GatewayAclUpdate | SwitchAclUpdate | EapAclUpdate


@dataclass(frozen=True)
class AclMutationResult:
    """Verified saved identities/state, not a claim about device packet forwarding."""

    identities: tuple[AclIdentity, ...]
    snapshot: AclSnapshot = field(repr=False)
    no_op: bool = False

    def __post_init__(self):
        object.__setattr__(self, "identities", tuple(self.identities))


@dataclass(frozen=True)
class AclHandoff:
    """A proposed request, not evidence that it was dispatched or saved."""

    method: Literal["post", "put", "delete"]
    endpoint: str
    _payload_json: str | None = field(repr=False)

    @property
    def payload(self) -> dict[str, Any] | None:
        return json.loads(self._payload_json) if self._payload_json is not None else None


@dataclass(frozen=True)
class AclPreview:
    """Detached same-operation preimage; never a cross-process approval token."""

    operation: Literal["create", "update", "delete", "move"]
    snapshot: AclSnapshot = field(repr=False)
    identity: AclIdentity | None
    handoffs: tuple[AclHandoff, ...] = field(repr=False)
    _after_json: str | None = field(repr=False)
    _reference_stamp: str = field(repr=False)
    no_op: bool = False
    expected_new_rules: int = 0
    proposed_chain: tuple[AclIdentity, ...] = ()
    warnings: tuple[str, ...] = (
        "ACL changes can interrupt management access; reachability has not been verified.",
        "Saved controller state is not proof of device provisioning or packet forwarding.",
    )

    @property
    def context(self) -> AclContext:
        return self.snapshot.context

    @property
    def before(self) -> dict[str, Any] | None:
        if self.identity is None:
            return None
        return next(rule.raw_data for rule in self.snapshot.rules if rule.id == self.identity.id)

    @property
    def after(self) -> dict[str, Any] | None:
        return json.loads(self._after_json) if self._after_json is not None else None
