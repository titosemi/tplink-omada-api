"""Definitions for Omada network data objects."""

from copy import deepcopy

from .definitions import OmadaApiData
from .group_models import IpSubnet, ObservedMacMember, PortRange, parse_port


class DhcpReservation(OmadaApiData):
    """DHCP reservation on an Omada controller."""

    @property
    def id(self) -> str:
        """Reservation ID."""
        return self._data["id"]

    @property
    def mac(self) -> str:
        """Device MAC address."""
        return self._data["mac"]

    @property
    def ip(self) -> str:
        """Reserved IP address."""
        return self._data["ip"]

    @property
    def description(self) -> str | None:
        """Description / name for the reservation."""
        return self._data.get("description")

    @property
    def status(self) -> bool | None:
        """Whether the reservation is active."""
        return self._data.get("status")

    @property
    def net_id(self) -> str | None:
        """ID of the network this reservation belongs to."""
        return self._data.get("netId")

    @property
    def net_name(self) -> str | None:
        """Name of the network this reservation belongs to."""
        return self._data.get("netName")

    @property
    def client_name(self) -> str | None:
        """Name of the client associated with this reservation."""
        return self._data.get("clientName")

    @property
    def export_to_ip_mac_binding(self) -> bool | None:
        """Whether to export this reservation to IP-MAC binding."""
        return self._data.get("exportToIpMacBinding")


class LanNetwork(OmadaApiData):
    """LAN network configuration."""

    @property
    def id(self) -> str:
        """Controller ID for the LAN network."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """LAN network name."""
        return self._data["name"]

    @property
    def purpose(self) -> str:
        """Controller network purpose."""
        return self._data["purpose"]

    @property
    def vlan_id(self) -> int | None:
        """VLAN ID, when configured."""
        return self._data.get("vlan")

    @property
    def gateway_subnet(self) -> str | None:
        """Gateway IPv4 subnet in CIDR notation, when configured."""
        return self._data.get("gatewaySubnet")

    @property
    def dhcp_enabled(self) -> bool | None:
        """Whether DHCP is enabled for the network, when reported."""
        dhcp_settings = self._data.get("dhcpSettings")
        if dhcp_settings is None:
            return None
        return dhcp_settings.get("enable")


class LanProfile(OmadaApiData):
    """LAN port profile (VLAN profile for switch ports)."""

    # Properties defined during vlan-listing implementation


class _AclRule(OmadaApiData):
    """Shared observed fields; preserve raw vendor data without coercing it."""

    @property
    def id(self) -> str:
        """Stable rule ID, scoped to its family and site."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """Rule description in the v2 API's name field."""
        return self._data["name"]

    @property
    def family(self) -> int:
        """Gateway0, switch1 or EAP2."""
        return self._data["type"]

    @property
    def enabled(self) -> bool | None:
        """Saved enabled state, if the controller reports it."""
        return self._data.get("status")

    @property
    def index(self) -> int:
        """Saved priority slot, not a stable identifier."""
        return self._data["index"]

    @property
    def policy(self) -> int:
        """Deny0 or permit1; retain unknown readable vendor values."""
        return self._data["policy"]

    @property
    def protocols(self) -> tuple[int, ...]:
        """Saved protocol numbers;256 is the controller's all marker."""
        return tuple(self._data["protocols"])

    @property
    def source_type(self) -> int:
        """Source selector discriminator, not a group resource kind."""
        return self._data["sourceType"]

    @property
    def source_ids(self) -> tuple[str, ...]:
        """Source references in the selector's own namespace."""
        return tuple(self._data["sourceIds"])

    @property
    def destination_type(self) -> int:
        """Destination selector discriminator."""
        return self._data["destinationType"]

    @property
    def destination_ids(self) -> tuple[str, ...]:
        """Destination references in the selector's own namespace."""
        return tuple(self._data["destinationIds"])

    @property
    def schedule_id(self) -> str | None:
        """Saved schedule reference, where the family/controller supports it."""
        return self._data.get("timeRangeId")

    @property
    def syslog(self) -> bool | None:
        """Observed log flag; its presence alone does not grant write support."""
        return self._data.get("syslog")


class GatewayAcl(_AclRule):
    """Gateway ACL rule."""

    @property
    def direction(self) -> dict | None:
        """Saved directions including any readable vendor extensions."""
        return deepcopy(self._data.get("direction"))

    @property
    def state_mode(self) -> int | None:
        """Observed automatic/manual state selector, when present."""
        return self._data.get("stateMode")

    @property
    def states(self) -> dict | None:
        """Saved state flags without defaulting unreported conditions."""
        return deepcopy(self._data.get("states"))


class SwitchAcl(_AclRule):
    """Switch ACL rule."""

    @property
    def binding_type(self) -> int | None:
        """Saved attachment mode, including unknown readable future modes."""
        return self._data.get("bindingType")

    @property
    def network_id(self) -> str | None:
        """Network referenced by VLAN attachment modes."""
        return self._data.get("networkId")

    @property
    def bridge_vlan(self) -> int | None:
        """Selected bridge VLAN, if separately reported."""
        return self._data.get("bindingBridgeVlan")

    @property
    def custom_ports(self) -> tuple[dict, ...] | None:
        """Detached saved ordinary/stack port and LAG assignments."""
        value = self._data.get("customAclPorts")
        return tuple(deepcopy(value)) if value is not None else None

    @property
    def custom_switches(self) -> tuple[str, ...] | None:
        """Selected standalone switches in VLAN attachment mode3."""
        value = self._data.get("customAclOsws")
        return tuple(value) if value is not None else None

    @property
    def custom_stacks(self) -> tuple[str, ...] | None:
        """Selected switch stacks in VLAN attachment mode3."""
        value = self._data.get("customAclStacks")
        return tuple(value) if value is not None else None

    @property
    def ether_type(self) -> dict | None:
        """Saved EtherType enablement/value, not an inferred default."""
        return deepcopy(self._data.get("etherType"))


class EapAcl(_AclRule):
    """EAP (access point) ACL rule."""


class GroupProfile(OmadaApiData):
    """Group profile (IP group, MAC group, IP-Port group, etc.)."""

    @property
    def id(self) -> str | None:
        return self._data.get("groupId")

    @property
    def name(self) -> str | None:
        return self._data.get("name")

    @property
    def group_type(self) -> int | None:
        return self._data.get("type")

    @property
    def ip_members(self) -> tuple[IpSubnet, ...]:
        return tuple(IpSubnet(row["ip"], int(row["mask"])) for row in self._data.get("ipList") or [])

    @property
    def port_members(self) -> tuple[PortRange, ...]:
        rows = self._data.get("portList")
        if rows is None:
            return ()
        if not isinstance(rows, list):
            raise TypeError("Malformed observed port membership")
        return tuple(parse_port(text) for text in rows)

    @property
    def mac_members(self) -> tuple[ObservedMacMember, ...]:
        members = []
        for row in self._data.get("macAddressList") or []:
            if row.get("name") is not None and not isinstance(row["name"], str):
                raise ValueError("Malformed observed MAC alias")
            if row.get("ruleId") is not None and type(row["ruleId"]) not in (str, int):
                raise ValueError("Malformed observed MAC rule ID")
            members.append(ObservedMacMember(
                row["macAddress"], row.get("name"), row.get("ruleId"), "ruleId" in row, "name" in row,
            ))
        return tuple(members)


class IpMacBinding(OmadaApiData):
    """IP-MAC binding entry."""

    # Properties defined during ip-mac-bindings implementation
