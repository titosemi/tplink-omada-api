"""CLI management of WireGuard interfaces, peers and local client configurations."""

import json
import os
from argparse import BooleanOptionalAction
from pathlib import Path

from tplink_omada_client.exceptions import OmadaClientException
from tplink_omada_client.wireguard import (
    WireGuardInterfaceCreate,
    WireGuardInterfaceUpdate,
    WireGuardKind,
    WireGuardPeerCreate,
    WireGuardPeerUpdate,
    client_configuration,
    generate_private_key,
    public_key,
)
from tplink_omada_client.wireguard_client import WireGuardWriteUncertain

from .config import get_target_config, to_omada_connection


def write_private_file(path, content):
    """Create an explicit secret artifact privately, never replacing an existing path."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(content)


def _key_file(path):
    if path is None:
        return None
    return Path(path).read_text(encoding="utf-8").strip()


def _print(value):
    print(json.dumps(value, indent=2, ensure_ascii=False))


async def _request(args, client, kind, *, create):
    if kind is WireGuardKind.INTERFACE:
        return _interface_request(args, create=create)
    return await _peer_request(args, client, create=create)


def _interface_request(args, *, create):
    values = {key: args.get(key) for key in ("name", "enabled") if args.get(key) is not None}
    for key in ("local_ip", "mtu", "listen_port"):
        if args.get(key) is not None:
            values[key] = args[key]
    key = _key_file(args.get("private_key_file"))
    if key is not None or create:
        values["private_key"] = key if key is not None else generate_private_key()
    return WireGuardInterfaceCreate(**values) if create else WireGuardInterfaceUpdate(**values)


async def _peer_request(args, client, *, create):
    values = {key: args.get(key) for key in ("name", "enabled") if args.get(key) is not None}
    for key in ("endpoint", "endpoint_port", "keepalive", "comment"):
        if args.get(key) is not None:
            values[key] = args[key]
    if args.get("clear_endpoint"):
        if args.get("endpoint") is not None or args.get("endpoint_port") is not None:
            raise ValueError("Choose endpoint replacement or --clear-endpoint")
        values["endpoint"] = ""
    if args.get("interface"):
        values["interface_id"] = (await client.show(WireGuardKind.INTERFACE, args["interface"])).id
    if args.get("allow_address") is not None:
        values["allowed_addresses"] = tuple(args["allow_address"])
    values.update(_peer_keys(args))
    return WireGuardPeerCreate(**values) if create else WireGuardPeerUpdate(**values)


def _peer_keys(args):
    values = {}
    key = _key_file(args.get("private_key_file"))
    if key is not None:
        values["public_key"] = public_key(key)
    elif args.get("public_key") is not None:
        values["public_key"] = args["public_key"]
    preshared = _key_file(args.get("preshared_key_file"))
    if preshared is not None:
        values["preshared_key"] = preshared
    elif args.get("clear_preshared_key"):
        values["preshared_key"] = ""
    return values


async def _export(args, client, peer):
    interface = await client.show(WireGuardKind.INTERFACE, peer.raw_data["interfaceId"], by_id=True)
    content = client_configuration(
        interface.raw_data,
        peer.raw_data,
        private_key=_key_file(args["private_key_file"]),
        endpoint=args["endpoint"],
        routes=tuple(args["route"]),
        address=args["address"],
        dns=tuple(args.get("dns") or ()),
    )
    write_private_file(args["output"], content)
    _print({"configurationFile": args["output"], "peerId": peer.id})


async def _manage(args, client):
    if args["wg_command"] in {"status", "diagnose"}:
        _print(await (client.status() if args["wg_command"] == "status" else client.diagnose()))
        return
    kind, operation = WireGuardKind(args["wg_kind"]), args["wg_operation"]
    if operation == "list":
        rows = await (client.interfaces() if kind is WireGuardKind.INTERFACE else client.peers())
        _print([row.data for row in rows])
        return
    if operation == "create":
        request = await _request(args, client, kind, create=True)
        preview = await client.preview_create(request)
    else:
        record = await client.show(kind, args["resource"], by_id=args.get("id", False))
        if operation == "show":
            _print(record.data)
            return
        if operation == "export":
            await _export(args, client, record)
            return
        if operation == "delete":
            preview = await client.preview_delete(kind, record.id)
            request = None
        else:
            if operation in {"enable", "disable"}:
                update = WireGuardInterfaceUpdate if kind is WireGuardKind.INTERFACE else WireGuardPeerUpdate
                request = update(enabled=operation == "enable")
            else:
                request = await _request(args, client, kind, create=False)
            preview = await client.preview_update(kind, record.id, request)
    await _apply_or_preview(args, client, kind, operation, request, preview)


async def _apply_or_preview(args, client, kind, operation, request, preview):
    if not args.get("apply"):
        _print(preview.data)
        return
    if operation == "create":
        record = await client.create(request, expected=preview)
    elif operation == "delete":
        await client.delete(kind, preview.identity, expected=preview)
        _print({"deleted": preview.identity})
        return
    else:
        record = await client.update(kind, preview.identity, request, expected=preview)
    _print(record.data)


async def command_wireguard(args):
    try:
        if args["wg_command"] == "keygen":
            private = generate_private_key()
            write_private_file(args["output"], private + "\n")
            _print({"publicKey": public_key(private), "privateKeyFile": args["output"]})
            return 0
        config = get_target_config(args.get("target", ""))
        async with to_omada_connection(config) as connection:
            site = await connection.get_site_client(config.site)
            await _manage(args, site.wireguard)
        return 0
    except WireGuardWriteUncertain as error:
        print(str(error))
        return 3
    except (OmadaClientException, TimeoutError):
        print("WireGuard controller request failed; check connectivity, authentication and controller support.")
        return 2
    except (ValueError, TypeError) as error:
        print(str(error))
        return 1
    except OSError:
        print("Could not read or create the requested key/configuration file; output files must not already exist.")
        return 1


def _fields(parser, kind, *, create):
    parser.add_argument("--name", required=create)
    parser.add_argument("--enabled", action=BooleanOptionalAction, default=True if create else None)
    if kind is WireGuardKind.INTERFACE:
        parser.add_argument("--local-ip", required=create)
        parser.add_argument("--mtu", type=int, default=1420 if create else None)
        parser.add_argument("--listen-port", type=int, default=51820 if create else None)
        parser.add_argument("--private-key-file")
    else:
        parser.add_argument("--interface", required=create, help="Existing interface ID or exact name")
        parser.add_argument("--allow-address", action="append", required=create, help="Peer source subnet in CIDR notation; repeat")
        keys = parser.add_mutually_exclusive_group(required=create)
        keys.add_argument("--public-key")
        keys.add_argument("--private-key-file", help="Derive the peer public key locally from this client key")
        parser.add_argument("--endpoint")
        parser.add_argument("--endpoint-port", type=int)
        if not create:
            parser.add_argument("--clear-endpoint", action="store_true")
        shared = parser.add_mutually_exclusive_group()
        shared.add_argument("--preshared-key-file")
        if not create:
            shared.add_argument("--clear-preshared-key", action="store_true")
        parser.add_argument("--keepalive", type=int, default=25 if create else None)
        parser.add_argument("--comment")


def arg_parser(subparsers):
    parser = subparsers.add_parser("wireguard", help="Manage WireGuard interfaces, peers and client configurations")
    commands = parser.add_subparsers(dest="wg_command", required=True)
    keygen = commands.add_parser("keygen", help="Generate a local client key and print its public key")
    keygen.add_argument("--output", required=True, help="New private key file (mode 0600)")
    keygen.set_defaults(func=command_wireguard)
    commands.add_parser("status", help="Show tunnel handshakes and traffic reported by the controller").set_defaults(func=command_wireguard)
    commands.add_parser("diagnose", help="Compare controller inventory with live gateway WireGuard routes").set_defaults(
        func=command_wireguard
    )
    for kind in WireGuardKind:
        resource = commands.add_parser(
            kind.value, aliases=["server"] if kind is WireGuardKind.INTERFACE else [], help="Manage " + kind.value + " resources"
        )
        operations = resource.add_subparsers(dest="wg_operation", required=True)
        names = ["list", "show", "create", "modify", "enable", "disable", "delete"]
        if kind is WireGuardKind.PEER:
            names.append("export")
        for operation in names:
            command = operations.add_parser(operation)
            command.set_defaults(func=command_wireguard, wg_kind=kind.value)
            if operation not in {"list", "create"}:
                command.add_argument("resource", help="Exact ID or unambiguous name")
                command.add_argument("--id", action="store_true", help="Match exact ID only")
            if operation in {"create", "modify"}:
                _fields(command, kind, create=operation == "create")
            if operation not in {"list", "show", "export"}:
                command.add_argument("--apply", action="store_true", help="Apply after checking the preview; otherwise only preview")
            if operation == "export":
                command.add_argument("--private-key-file", required=True)
                command.add_argument("--address", required=True, help="Client tunnel address/prefix")
                command.add_argument("--endpoint", required=True, help="Public gateway IP or DNS name, without a port")
                command.add_argument("--route", action="append", required=True, help="Client destination CIDR; repeat")
                command.add_argument("--dns", action="append")
                command.add_argument("--output", required=True, help="New client configuration file (mode 0600)")
