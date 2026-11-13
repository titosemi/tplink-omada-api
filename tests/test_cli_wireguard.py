"""CLI journeys use the actual lifecycle with a synthetic controller."""

import json
import stat
from types import SimpleNamespace

import pytest
from test_wireguard import PRIVATE, PUBLIC
from test_wireguard_client import setup_client


def command(monkeypatch, argv):
    from tplink_omada_client import cli
    from tplink_omada_client.cli import command_wireguard

    api, client = setup_client()

    class Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get_site_client(self, site):
            return SimpleNamespace(wireguard=client)

    monkeypatch.setattr(command_wireguard, "get_target_config", lambda target: SimpleNamespace(site="site-a"))
    monkeypatch.setattr(command_wireguard, "to_omada_connection", lambda cfg: Connection())
    return cli.main(["wireguard", *argv]), api


def test_interface_create_previews_without_mutation(monkeypatch, capsys):
    code, api = command(monkeypatch, ["interface", "create", "--name", "other", "--local-ip", "10.91.0.1", "--listen-port", "51821"])
    assert code == 0
    assert all(method == "get" for method, *_ in api.calls)
    output = json.loads(capsys.readouterr().out)
    assert output["payload"]["privateKey"] == "[redacted]"


def test_peer_create_apply_and_normal_show_are_redacted(monkeypatch, capsys):
    code, api = command(
        monkeypatch,
        [
            "peer",
            "create",
            "--name",
            "alice",
            "--interface",
            "remote",
            "--public-key",
            PUBLIC,
            "--allow-address",
            "10.90.0.2/32",
            "--apply",
        ],
    )
    assert code == 0
    assert api.peers[0]["name"] == "alice"
    assert "new-peer" in capsys.readouterr().out
    code, _ = command(monkeypatch, ["interface", "show", "remote"])
    output = capsys.readouterr().out
    assert code == 0
    assert PRIVATE not in output
    assert "[redacted]" in output


def test_enable_disable_preview_does_not_write(monkeypatch, capsys):
    code, api = command(monkeypatch, ["interface", "disable", "remote"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["payload"]["status"] is False
    assert all(method == "get" for method, *_ in api.calls)


def test_keygen_creates_private_file_and_refuses_overwrite(tmp_path, capsys):
    from tplink_omada_client import cli
    from tplink_omada_client.wireguard import public_key

    output = tmp_path / "client.key"
    assert cli.main(["wireguard", "keygen", "--output", str(output)]) == 0
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    private = output.read_text().strip()
    assert public_key(private) in capsys.readouterr().out
    assert cli.main(["wireguard", "keygen", "--output", str(output)]) != 0
    assert output.read_text().strip() == private
    assert private not in capsys.readouterr().out


def test_existing_secret_destination_is_never_followed(tmp_path):
    from tplink_omada_client.cli.command_wireguard import write_private_file

    target = tmp_path / "original"
    target.write_text("keep")
    output = tmp_path / "link"
    output.symlink_to(target)
    with pytest.raises(FileExistsError):
        write_private_file(output, PRIVATE)
    assert target.read_text() == "keep"


def test_status_and_list_use_read_only_commands(monkeypatch, capsys):
    for argv in [["status"], ["interface", "list"], ["peer", "list"]]:
        code, api = command(monkeypatch, argv)
        assert code == 0
        assert all(method == "get" for method, *_ in api.calls)
        assert PRIVATE not in capsys.readouterr().out


def test_diagnose_cli_reports_controller_and_gateway_separately(monkeypatch, capsys):
    code, api = command(monkeypatch, ["diagnose"])
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["controllerInterfaceCount"] == 1
    assert report["gatewayWireGuardInterfaces"] == []
    assert report["controllerGatewayMismatch"] is False
    assert all(call[0] == "get" for call in api.calls)
