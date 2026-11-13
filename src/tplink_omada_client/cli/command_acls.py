"""Ordinary, preview-first ACL commands backed by the typed site client."""

import json
import sys
from argparse import BooleanOptionalAction

from ..acl_models import (
    AclFamily,
    AclPolicy,
    AclSelector,
    AllPortsBinding,
    CustomPortsBinding,
    EapAclCreate,
    EapAclUpdate,
    EtherType,
    GatewayAclCreate,
    GatewayAclUpdate,
    GatewayDirection,
    GatewayStates,
    SelectorKind,
    SwitchAclCreate,
    SwitchAclUpdate,
    SwitchPortBinding,
    VlanBinding,
)
from ..acls import _safe_id
from ..exceptions import AclWriteUncertain, OmadaClientException
from . import config
from .util import get_target_argument

_FAMILIES = {"gateway": AclFamily.GATEWAY, "switch": AclFamily.SWITCH, "eap": AclFamily.EAP}
_SELECTORS = {kind.name.lower().replace("_", "-"): kind for kind in SelectorKind}
_UPDATES = {AclFamily.GATEWAY: GatewayAclUpdate, AclFamily.SWITCH: SwitchAclUpdate, AclFamily.EAP: EapAclUpdate}
_OPERATIONS = {"list", "show", "create", "modify", "delete", "enable", "disable", "move"}
_GATEWAY_OPTIONS = {"direction", "wan_in", "vpn_in", "state_mode", "state", "syslog", "ipsec"}
_PORT_OPTIONS = {"switch_port", "switch_lag", "stack_port", "stack_lag"}
_VLAN_OPTIONS = {"vlan_network_id", "bridge_vlan", "switch_id", "stack_id"}
_SWITCH_OPTIONS = {"binding_mode", "ether_type", "no_ether_type"} | _PORT_OPTIONS | _VLAN_OPTIONS


def _selector(args, side, *, required=False):
    kind, ids = args.get(side + "_type"), args.get(side + "_id")
    if kind is None:
        if required or ids is not None:
            raise ValueError("Matching replacement requires an explicit selector kind and its complete ID collection")
        return None
    return AclSelector(_SELECTORS[kind], tuple(ids or ()))


def _common_request(args, *, create):
    protocols = args.get("protocol")
    values = {"name": args.get("name"), "policy": AclPolicy[args["policy"].upper()] if args.get("policy") is not None else None,
              "protocols": tuple(256 if value == "all" else int(value) for value in protocols) if protocols is not None else None,
              "source": _selector(args, "source", required=create), "destination": _selector(args, "destination", required=create),
              "enabled": args.get("enabled")}
    if create and values["enabled"] is None:
        values["enabled"] = True
    return values


def _gateway_fields(args, *, create):
    direction = None
    if create or any(args.get(key) is not None for key in ("direction", "wan_in", "vpn_in")):
        selected = args.get("direction") or ()
        direction = GatewayDirection("lan-to-lan" in selected, "lan-to-wan" in selected,
                                     tuple(args.get("wan_in") or ()), tuple(args.get("vpn_in") or ()))
    states = args.get("state")
    return {"direction": direction,
            "state_mode": {"auto": 0, "manual": 1}[args["state_mode"]] if args.get("state_mode") else (0 if create else None),
            "states": GatewayStates(**{name: name in states for name in ("new", "established", "invalid", "related")})
            if states is not None else None,
            "syslog": args["syslog"] if args.get("syslog") is not None else (False if create else None),
            "ipsec": args.get("ipsec")}


def _check_family_options(args, family, *, create):
    forbidden = (_SWITCH_OPTIONS if family is AclFamily.GATEWAY else _GATEWAY_OPTIONS if family is AclFamily.SWITCH
                 else _GATEWAY_OPTIONS | _SWITCH_OPTIONS | {"bi_directional", "schedule", "clear_schedule"})
    if any(args.get(key) is not None for key in forbidden):
        raise ValueError("An explicitly supplied ACL option is inapplicable to this family")
    if not create and args.get("bi_directional") is not None:
        raise ValueError("Bidirectional creation is not an edit operation")


def _port_number(value):
    try:
        return int(value)
    except ValueError:
        raise ValueError("Port/LAG IDs require decimal integers") from None


def _custom_ports(args):
    selected = {}
    for key, field, stacked in (("switch_port", "port_ids", False), ("switch_lag", "lag_ids", False),
                                ("stack_port", "standard_port_ids", True), ("stack_lag", "lag_ids", True)):
        for values in args.get(key) or ():
            stack, mac, value = values if stacked else (None, *values)
            row = selected.setdefault((mac, stack), {"port_ids": [], "lag_ids": [], "standard_port_ids": []})
            row[field].append(value if field == "standard_port_ids" else _port_number(value))
    return CustomPortsBinding(tuple(SwitchPortBinding(mac, stack_id=stack, **fields)
                                    for (mac, stack), fields in selected.items()))


def _binding(args, *, create):
    mode = args.get("binding_mode")
    supplied = {key for key in _PORT_OPTIONS | _VLAN_OPTIONS if args.get(key) is not None}
    if mode is None:
        if create or supplied:
            raise ValueError("Switch assignments require an explicit binding mode")
        return None
    if mode == "all-ports":
        if supplied:
            raise ValueError("Selected assignment options are inapplicable to all-ports binding")
        return AllPortsBinding()
    if mode == "custom-ports":
        if supplied & _VLAN_OPTIONS:
            raise ValueError("VLAN options are inapplicable to custom-port binding")
        return _custom_ports(args)
    if supplied & _PORT_OPTIONS or (mode == "vlan" and supplied & {"switch_id", "stack_id"}):
        raise ValueError("Selected assignment options are inapplicable to this VLAN binding")
    return VlanBinding(args.get("vlan_network_id"), bridge_vlan=args.get("bridge_vlan"),
                       switches=tuple(args.get("switch_id") or ()) if mode == "selected-vlan" else None,
                       stacks=tuple(args.get("stack_id") or ()))


def _switch_fields(args, *, create):
    ether_type = EtherType() if create else None
    if args.get("ether_type") is not None:
        ether_type = EtherType(True, args["ether_type"])
    elif args.get("no_ether_type"):
        ether_type = EtherType(False)
    return {"binding": _binding(args, create=create), "ether_type": ether_type}


def _request(args, family):
    create = args["acl_command"] == "create"
    _check_family_options(args, family, create=create)
    values = _common_request(args, create=create)
    if family is AclFamily.EAP:
        return EapAclCreate(**values) if create else EapAclUpdate(**values)
    values["schedule_id"] = "" if args.get("clear_schedule") else args.get("schedule")
    if create:
        values["bi_directional"] = args.get("bi_directional") is True
    if family is AclFamily.GATEWAY:
        values.update(_gateway_fields(args, create=create))
        return GatewayAclCreate(**values) if create else GatewayAclUpdate(**values)
    values.update(_switch_fields(args, create=create))
    return SwitchAclCreate(**values) if create else SwitchAclUpdate(**values)


async def _resolve(site, target, family, *, by_id=False):
    if by_id:
        _safe_id(target)
    scopes = [family] if family is not None else list(AclFamily)
    candidates = [(scope, rule) for scope in scopes for rule in (await site.get_acl_snapshot(scope)).rules]
    matches = [(scope, rule.id) for scope, rule in candidates if rule.id == target]
    if not matches and not by_id:
        matches = [(scope, rule.id) for scope, rule in candidates if rule.name == target]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous ACL target; specify --type and its exact ID")
    from ..acl_models import AclIdentity

    return AclIdentity(*matches[0])


async def _read(site, args, family):
    if args["acl_command"] == "show":
        identity = await _resolve(site, args["rule"], family, by_id=args.get("id", False))
        state = await site.get_acl_snapshot(identity.family)
        print(json.dumps(next(rule.raw_data for rule in state.rules if rule.id == identity.id), indent=2, sort_keys=True))
        return
    for scope in ([family] if family is not None else AclFamily):
        state = await site.get_acl_snapshot(scope)
        print(f"{scope.name}: ID | index | enabled | policy | name")
        for rule in sorted(state.rules, key=lambda rule: rule.index):
            print(f"{rule.id} | {rule.index} | {rule.enabled} | {rule.policy} | {rule.name}")
            if args.get("dump"):
                print(json.dumps(rule.raw_data, sort_keys=True))


async def _prepare(site, args, family):
    operation = args["acl_command"]
    if operation == "create":
        request = _request(args, family)
        return await site.preview_acl_create(request), request, None
    identity = await _resolve(site, args["rule"], family, by_id=args.get("id", False))
    if operation in {"modify", "enable", "disable"}:
        request = (_UPDATES[identity.family](enabled=operation == "enable") if operation != "modify"
                   else _request(args, identity.family))
        return await site.preview_acl_update(identity, request), request, None
    if operation == "delete":
        return await site.preview_acl_delete(identity), None, None
    if operation == "move":
        anchor = await _resolve(site, args.get("before") or args.get("after"), identity.family, by_id=args.get("id", False))
        return await site.preview_acl_move(identity, anchor, before=args.get("before") is not None), None, anchor
    raise ValueError("Unknown ACL mutation operation")


async def _apply(site, args, preview, request, anchor):
    operation = args["acl_command"]
    if operation == "create":
        return await site.create_acl(request, expected=preview)
    if operation in {"modify", "enable", "disable"}:
        return await site.update_acl(preview.identity, request, expected=preview)
    if operation == "delete":
        await site.delete_acl(preview.identity, expected=preview)
        return None
    if operation == "move":
        return await site.move_acl(preview.identity, anchor, before=args.get("before") is not None, expected=preview)
    raise ValueError("Unknown ACL mutation operation")


def _print_preview(preview):
    print(f"{preview.operation.upper()} {preview.snapshot.family.name}: "
          f"controller {preview.context.controller}, site {preview.context.site_id}")
    if preview.before is not None:
        print("Before: " + json.dumps(preview.before, sort_keys=True))
    if preview.after is not None:
        print("After:  " + json.dumps(preview.after, sort_keys=True))
    for warning in preview.warnings:
        print("WARNING: " + warning)
    if preview.proposed_chain:
        print("Proposed order: " + " -> ".join(identity.id for identity in preview.proposed_chain))


async def command_acl(args):
    try:
        operation = args.get("acl_command")
        if operation not in _OPERATIONS:
            raise ValueError("Unknown ACL operation")
        family = _FAMILIES.get(args.get("type"))
        settings = config.get_target_config(get_target_argument(args))
        async with config.to_omada_connection(settings) as client:
            site = await client.get_site_client(settings.site)
            if operation in {"list", "show"}:
                await _read(site, args, family)
                return 0
            preview, request, anchor = await _prepare(site, args, family)
            _print_preview(preview)
            if not args.get("apply"):
                print("Preview only; no mutation sent. Use --apply to execute.")
                return 0
            result = await _apply(site, args, preview, request, anchor)
            if result is not None and result.no_op:
                print("No change; no write sent.")
            else:
                identities = result.identities if result is not None else (preview.identity,)
                print("Verified saved state: " + ", ".join(item.id for item in identities))
        return 0
    except AclWriteUncertain as error:
        print(str(error), file=sys.stderr)
        return 1
    except (ValueError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except OmadaClientException:
        print("ACL request failed; no successful saved-state verification was reported.", file=sys.stderr)
        return 1


def _match_arguments(parser, *, create):
    parser.add_argument("--name", required=create)
    parser.add_argument("--policy", choices=("deny", "permit"), required=create)
    parser.add_argument("--protocol", action="append", required=create, help="Repeat all or a supported IANA number")
    for side in ("source", "destination"):
        parser.add_argument("--" + side + "-type", choices=_SELECTORS, required=create)
        parser.add_argument("--" + side + "-id", action="append", help="Complete reference-ID replacement; repeat for multiple IDs")
    parser.add_argument("--enabled", action=BooleanOptionalAction, default=None)


def _family_arguments(parser):
    parser.add_argument("--direction", action="append", choices=("lan-to-lan", "lan-to-wan"))
    parser.add_argument("--wan-in", action="append")
    parser.add_argument("--vpn-in", action="append")
    parser.add_argument("--state-mode", choices=("auto", "manual"))
    parser.add_argument("--state", action="append", choices=("new", "established", "invalid", "related"))
    parser.add_argument("--syslog", action=BooleanOptionalAction, default=None)
    parser.add_argument("--ipsec", type=int, choices=(0, 1, 2))
    _switch_arguments(parser)
    parser.add_argument("--bi-directional", action=BooleanOptionalAction, default=None)
    schedule = parser.add_mutually_exclusive_group()
    schedule.add_argument("--schedule")
    schedule.add_argument("--clear-schedule", action="store_true", default=None)


def _switch_arguments(parser):
    parser.add_argument("--binding-mode", choices=("all-ports", "custom-ports", "vlan", "selected-vlan"))
    parser.add_argument("--switch-port", nargs=2, action="append", metavar=("MAC", "PORT"))
    parser.add_argument("--switch-lag", nargs=2, action="append", metavar=("MAC", "LAG"))
    parser.add_argument("--stack-port", nargs=3, action="append", metavar=("STACK", "MASTER_MAC", "UNIT/SLOT/PORT"))
    parser.add_argument("--stack-lag", nargs=3, action="append", metavar=("STACK", "MASTER_MAC", "LAG"))
    parser.add_argument("--vlan-network-id")
    parser.add_argument("--bridge-vlan", type=int)
    parser.add_argument("--switch-id", action="append")
    parser.add_argument("--stack-id", action="append")
    ether = parser.add_mutually_exclusive_group()
    ether.add_argument("--ether-type")
    ether.add_argument("--no-ether-type", action="store_true", default=None)


def arg_parser(subparsers):
    parser = subparsers.add_parser("acl", help="Manage gateway, switch and access-point ACLs")
    commands = parser.add_subparsers(dest="acl_command", required=True)
    for operation in ("list", "show", "create", "modify", "delete", "enable", "disable", "move"):
        command = commands.add_parser(operation, help=operation.capitalize() + " ACL rules")
        command.add_argument("--type", choices=_FAMILIES, required=operation == "create")
        command.set_defaults(func=command_acl)
        if operation not in {"list", "create"}:
            command.add_argument("rule", help="Exact ID or unambiguous exact name")
            command.add_argument("--id", action="store_true", help="Resolve target/anchor as exact IDs only")
        if operation not in {"list", "show"}:
            command.add_argument("--apply", action="store_true", help="Apply only after rechecking the inspected preview")
        if operation in {"create", "modify"}:
            _match_arguments(command, create=operation == "create")
            _family_arguments(command)
        if operation == "move":
            placement = command.add_mutually_exclusive_group(required=True)
            placement.add_argument("--before", help="Place immediately before this anchor")
            placement.add_argument("--after", help="Place immediately after this anchor")
        if operation == "list":
            command.add_argument("--dump", action="store_true")
