"""Normal ACL parser/entry-point journeys; never read real user configuration."""

from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from test_acl_management import client

from tplink_omada_client.cli import config, main


def test_acl_help_is_registered_on_the_actual_entry_point(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["acl", "--help"])
    assert caught.value.code == 0
    output = capsys.readouterr().out
    for operation in ("list", "show", "create", "modify", "delete", "enable", "disable", "move"):
        assert operation in output


@pytest.fixture
def controller(monkeypatch):
    site, session = client()

    class Controller:
        async def get_site_client(self, name):
            assert name == "synthetic-site"
            return site

    @asynccontextmanager
    async def connection(settings):
        yield Controller()

    monkeypatch.setattr(config, "get_target_config", lambda target: SimpleNamespace(site="synthetic-site"))
    monkeypatch.setattr(config, "to_omada_connection", connection)
    return site, session


@pytest.mark.parametrize("apply", [False, True])
def test_eap_create_cli_previews_by_default_and_applies_the_same_inspected_operation(controller, capsys, apply):
    _, session = controller
    arguments = ["acl", "create", "--type", "eap", "--name", "synthetic", "--policy", "deny", "--protocol", "6",
                 "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any"]
    if apply:
        arguments.append("--apply")
    assert main(arguments) == 0
    assert [method for method, _, _ in session.requests if method != "get"] == (["post"] if apply else [])
    output = capsys.readouterr().out
    assert ("Verified" if apply else "Preview only") in output


@pytest.mark.parametrize("family, fields", [("gateway", ["--direction", "lan-to-wan"]),
                                             ("switch", ["--binding-mode", "all-ports"])])
def test_other_families_cli_require_and_use_explicit_effective_scope(controller, family, fields):
    _, session = controller
    arguments = ["acl", "create", "--type", family, "--name", "synthetic", "--policy", "permit", "--protocol", "6",
                 "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any",
                 *fields, "--apply"]
    assert main(arguments) == 0
    assert session.rules[0]["type"] == (0 if family == "gateway" else 1)
    if family == "gateway":
        assert session.rules[0]["direction"]["lanToWan"] is True
    else:
        assert session.rules[0]["bindingType"] == 0


def test_family_inapplicable_explicit_false_is_not_silently_ignored(controller, capsys):
    arguments = ["acl", "create", "--type", "eap", "--name", "synthetic", "--policy", "deny", "--protocol", "6",
                 "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any",
                 "--no-syslog", "--apply"]
    assert main(arguments) == 1
    assert not controller[1].rules
    assert "inapplicable" in capsys.readouterr().err


@pytest.mark.parametrize("fields, mode", [
    (["--binding-mode", "custom-ports", "--switch-port", "00-00-5E-00-53-01", "1"], 1),
    (["--binding-mode", "custom-ports", "--stack-port", "stack-a", "00-00-5E-00-53-02", "1/0/6"], 1),
    (["--binding-mode", "vlan", "--vlan-network-id", "network-a"], 2),
    (["--binding-mode", "selected-vlan", "--vlan-network-id", "network-a", "--switch-id", "00-00-5E-00-53-01"], 3),
])
def test_switch_all_attachment_variants_are_available_through_the_normal_cli(controller, fields, mode):
    _, session = controller
    arguments = ["acl", "create", "--type", "switch", "--name", "synthetic", "--policy", "deny", "--protocol", "6",
                 "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any",
                 *fields, "--apply"]
    assert main(arguments) == 0
    assert session.rules[0]["bindingType"] == mode
    if mode == 1:
        assert session.rules[0]["customAclPorts"]
    else:
        assert session.rules[0]["networkId"] == "network-a"


def test_cli_edit_enable_list_show_move_and_delete_journey(controller, capsys):
    import asyncio
    from copy import deepcopy

    from test_acl_management import create_request

    site, session = controller
    asyncio.run(site.create_acl(create_request()))
    session.rules.append({**deepcopy(session.rules[0]), "id": "anchor-rule", "index": 59, "name": "anchor"})
    assert main(["acl", "modify", "new-rule", "--id", "--name", "renamed", "--no-enabled", "--apply"]) == 0
    assert session.rules[0]["status"] is False and session.rules[0]["name"] == "renamed"
    assert main(["acl", "enable", "new-rule", "--id", "--apply"]) == 0
    assert session.rules[0]["status"] is True
    assert main(["acl", "list", "--type", "eap"]) == 0
    assert main(["acl", "show", "new-rule", "--type", "eap", "--id"]) == 0
    before_writes = len([method for method, _, _ in session.requests if method != "get"])
    assert main(["acl", "move", "new-rule", "--id", "--before", "anchor-rule", "--apply"]) == 0
    assert len([method for method, _, _ in session.requests if method != "get"]) == before_writes
    assert main(["acl", "delete", "new-rule", "--id", "--apply"]) == 0
    assert [row["id"] for row in session.rules] == ["anchor-rule"]
    assert "renamed" in capsys.readouterr().out


@pytest.mark.parametrize("family, scope", [
    ("gateway", ["--direction", "lan-to-wan"]),
    ("switch", ["--binding-mode", "all-ports"]),
    ("eap", []),
])
def test_each_family_supports_the_complete_cli_management_journey(controller, family, scope):
    from copy import deepcopy

    _, session = controller
    create = ["acl", "create", "--type", family, "--name", "journey", "--policy", "permit", "--protocol", "6",
              "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any",
              *scope]
    assert main(create) == 0
    assert all(method == "get" for method, _, _ in session.requests)
    assert main([*create, "--apply"]) == 0
    session.rules.append({**deepcopy(session.rules[0]), "id": "anchor-rule", "index": 59, "name": "anchor"})
    target = ["new-rule", "--type", family, "--id"]
    assert main(["acl", "list", "--type", family]) == 0
    assert main(["acl", "show", *target]) == 0
    for operation, fields in (("modify", ["--name", "renamed"]), ("disable", []), ("enable", []),
                              ("move", ["--after", "anchor-rule"]), ("delete", [])):
        previous = deepcopy(session.rules)
        assert main(["acl", operation, *target, *fields]) == 0
        assert session.rules == previous
        assert main(["acl", operation, *target, *fields, "--apply"]) == 0
        if operation in {"enable", "disable"}:
            assert next(row for row in session.rules if row["id"] == "new-rule")["status"] is (operation == "enable")
        if operation == "move":
            assert [row["id"] for row in sorted(session.rules, key=lambda row: row["index"])] == ["anchor-rule", "new-rule"]
    assert [row["id"] for row in session.rules] == ["anchor-rule"]


@pytest.mark.parametrize("operation", ["list", "show", "create", "modify", "delete", "enable", "disable", "move"])
def test_all_acl_help_pages_are_available_without_configuration(operation, capsys):
    with pytest.raises(SystemExit) as caught:
        main(["acl", operation, "--help"])
    assert caught.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_cli_uncertain_write_is_nonzero_and_does_not_print_server_material(controller, capsys):
    _, session = controller
    original = session.request
    responses = []

    def response_with_private_message(method, url, **kwargs):
        response = original(method, url, **kwargs)
        if method != "get":
            response._payload["msg"] = "synthetic-private-server-material"
            responses.append(response._payload)
        return response

    session.request = response_with_private_message
    session.after_write = lambda saved: saved.rules.clear()
    arguments = ["acl", "create", "--type", "eap", "--name", "synthetic", "--policy", "deny", "--protocol", "6",
                 "--source-type", "ip-group", "--source-id", "ip-a", "--destination-type", "ip-group", "--destination-id", "ip-any",
                 "--apply"]
    assert main(arguments) == 1
    assert len(responses) == 1 and responses[0]["errorCode"] == 0
    assert responses[0]["msg"] == "synthetic-private-server-material"
    assert not session.rules  # Intended post-save state change, not a callback TypeError.
    assert [method for method, _, _ in session.requests if method != "get"] == ["post"]
    assert session.requests[-1][0] == "get"  # The acknowledged write reached authoritative read-back.
    output = capsys.readouterr()
    assert "Verified saved state" not in output.out
    assert "synthetic-private-server-material" not in output.err
    assert "retry" in output.err.lower()


def test_cli_unknown_dispatch_refuses_before_reading_configuration(controller):
    import asyncio

    from tplink_omada_client.cli.command_acls import command_acl

    assert asyncio.run(command_acl({"acl_command": "unknown"})) == 1
    assert not controller[1].requests


def test_cli_binding_mode_change_never_becomes_delete_and_recreate(controller):
    from test_acl_builders import switch_row

    _, session = controller
    session.rules = [switch_row(bindingType=0, customAclPorts=[], timeRangeId=None)]
    assert main(["acl", "modify", "switch-a", "--type", "switch", "--id", "--binding-mode", "vlan",
                 "--vlan-network-id", "network-a", "--apply"]) == 1
    assert all(method == "get" for method, _, _ in session.requests)
