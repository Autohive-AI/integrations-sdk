"""Focused permission configuration and compatibility tests. No live API calls."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from autohive_integrations_sdk import (
    ActionHandler,
    ActionResult,
    ConfigurationError,
    ConnectedAccountHandler,
    ConnectedAccountInfo,
    Integration,
    PollingTriggerHandler,
    ResultType,
)
from autohive_integrations_sdk.permissions import PermissionConfig


def definitions():
    return {
        "version": 1,
        "scopes": {
            key: {
                "resource": "https://api.example.com",
                "scope": key,
                "display_name": key.upper(),
            }
            for key in ("read", "write", "extra")
        },
        "groups": {
            "read": {
                "display_name": "Read files",
                "scope_options": [["read", "extra"], ["write"]],
            },
            "edit": {
                "display_name": "Edit files",
                "description": "Change files",
                "scope_options": [["write"]],
            },
        },
        "controls": [
            {
                "id": "files",
                "display_name": "Files",
                "options": [
                    {"id": "off", "display_name": "Off", "groups": []},
                    {"id": "basic", "display_name": "Basic", "groups": ["read"]},
                    {
                        "id": "manage",
                        "display_name": "Manage",
                        "groups": ["read", "edit"],
                    },
                ],
            }
        ],
        "connected_account": {"required_permission_groups": []},
    }


def load(tmp_path, config_dict):
    path = tmp_path / "permissions.json"
    path.write_text(json.dumps(config_dict))
    return Integration.load(path)


@pytest.fixture
def protected_config(config_dict):
    config_dict["permissions"] = definitions()
    config_dict["actions"]["test_action"]["required_permission_groups"] = [
        "read",
        "edit",
    ]
    config_dict["actions"]["test_action"]["display_name"] = "Copy and edit"
    config_dict["polling_triggers"]["test_trigger"]["required_permission_groups"] = [
        "edit"
    ]
    return config_dict


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(version=2),
        lambda d: d.update(version=True),
        lambda d: d.pop("version"),
        lambda d: d.update(typo=True),
        lambda d: d.update(scopes=[]),
        lambda d: d.update(groups=[]),
        lambda d: d["scopes"].update(duplicate=d["scopes"]["read"]),
        lambda d: d["scopes"]["read"].update(resource=""),
        lambda d: d["scopes"]["read"].update(unused=True),
        lambda d: d["groups"]["read"].update(scope_options=[]),
        lambda d: d["groups"]["read"].update(scope_options=[[]]),
        lambda d: d["groups"]["read"].update(scope_options=["read"]),
        lambda d: d["groups"]["read"].update(scope_options=[["missing"]]),
        lambda d: d["groups"]["read"].update(scope_options=[["read", "read"]]),
        lambda d: d["groups"]["read"].update(
            scope_options=[["read", "extra"], ["extra", "read"]]
        ),
        lambda d: d["groups"]["read"].update(display_name=None),
        lambda d: d["groups"]["read"].update(description=1),
        lambda d: d["connected_account"].update(required_permission_groups=None),
        lambda d: d["connected_account"].update(required_permission_groups=["missing"]),
    ],
)
def test_invalid_definitions_fail_load(tmp_path, protected_config, change):
    change(protected_config["permissions"])
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)


@pytest.mark.parametrize("value", [None, "read", ["missing"], ["read", "read"], [1]])
@pytest.mark.parametrize(
    "kind,name", [("actions", "test_action"), ("polling_triggers", "test_trigger")]
)
def test_unclassified_or_bad_requirements(
    tmp_path, protected_config, value, kind, name
):
    protected_config[kind][name]["required_permission_groups"] = value
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)


def test_ambiguous_auth_and_null_contract(tmp_path, protected_config):
    protected_config["auth"]["scopes"] = []
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)
    protected_config["auth"].pop("scopes")
    protected_config["permissions"] = None
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)


def test_definitions_are_immutable_and_resource_specific():
    raw = definitions()
    config = PermissionConfig.parse(raw)
    raw["groups"]["edit"]["scope_options"][0].append("read")
    assert config.groups["edit"].scope_options == (("write",),)
    with pytest.raises(TypeError):
        config.groups["other"] = config.groups["edit"]
    raw = definitions()
    raw["scopes"]["other-resource"] = dict(
        raw["scopes"]["read"], resource="https://other.example.com"
    )
    assert PermissionConfig.parse(raw).scopes["other-resource"].scope == "read"


def test_config_retains_action_and_poll_requirements(tmp_path, protected_config):
    config = load(tmp_path, protected_config).config
    action = config.actions["test_action"]
    assert action.display_name == "Copy and edit"
    assert action.required_permission_groups == ("read", "edit")
    assert config.polling_triggers["test_trigger"].required_permission_groups == ("edit",)
    assert config.permissions.groups["read"].scope_options == (("read", "extra"), ("write",))


@pytest.mark.asyncio
async def test_empty_account_requirements_and_successful_poll(
    tmp_path, protected_config, execution_context
):
    integration = load(tmp_path, protected_config)

    @integration.connected_account()
    class Account(ConnectedAccountHandler):
        async def get_account_info(self, context):
            return ConnectedAccountInfo(username="local identity")

    @integration.polling_trigger("test_trigger")
    class Poll(PollingTriggerHandler):
        async def poll(self, inputs, last_poll_ts, context):
            return [{"id": "1", "data": {"message": "ok"}}]

    assert (
        await integration.get_connected_account(execution_context)
    ).type == ResultType.CONNECTED_ACCOUNT
    assert (
        len(
            await integration.execute_polling_trigger(
                "test_trigger", {"channel": "x"}, None, execution_context
            )
        )
        == 1
    )


def test_account_declaration_required_on_registration(tmp_path, protected_config):
    protected_config["permissions"].pop("connected_account")
    integration = load(tmp_path, protected_config)
    with pytest.raises(ConfigurationError):
        integration.connected_account()(object)


@pytest.mark.asyncio
@pytest.mark.parametrize("use_permissions", [False, True])
async def test_action_execution_uses_standard_context(
    tmp_path, protected_config, execution_context, use_permissions
):
    if not use_permissions:
        protected_config.pop("permissions")
    integration = load(tmp_path, protected_config)
    assert (integration.config.permissions is not None) == use_permissions

    @integration.action("test_action")
    class Greeting(ActionHandler):
        async def execute(self, inputs, context):
            return ActionResult({"greeting": "hello"})

    assert (
        await integration.execute_action(
            "test_action", {"name": "x"}, execution_context
        )
    ).type == ResultType.ACTION


@pytest.mark.parametrize(
    "kind,name", [("actions", "test_action"), ("polling_triggers", "test_trigger")]
)
def test_missing_requirement_key_fails_load(tmp_path, protected_config, kind, name):
    protected_config[kind][name].pop("required_permission_groups")
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)


def test_duplicate_json_keys_rejected_for_new_contract_only(tmp_path, protected_config):
    path = tmp_path / "duplicate.json"
    path.write_text(
        json.dumps(protected_config).replace(
            '"version": 1,', '"version": 1, "version": 1,'
        )
    )
    with pytest.raises(ConfigurationError, match="Duplicate JSON keys"):
        Integration.load(path)
    protected_config.pop("permissions")
    path.write_text(
        json.dumps(protected_config).replace(
            '"name": "test-integration",',
            '"name": "first", "name": "test-integration",',
        )
    )
    assert Integration.load(path).config.name == "test-integration"


def test_preserve_operation_descriptions(tmp_path, protected_config):
    action = "Read messages.\nReturns the full message body."
    poll = "Find messages with size < 1000."
    protected_config["actions"]["test_action"]["description"] = action
    protected_config["polling_triggers"]["test_trigger"]["description"] = poll

    config = load(tmp_path, protected_config).config
    assert config.actions["test_action"].description == action
    assert config.polling_triggers["test_trigger"].description == poll


@pytest.mark.parametrize(
    "field,value",
    [
        ("display_name", 42),
        ("display_name", "Read\nmail"),
        ("description", 42),
        ("description", " "),
    ],
)
def test_invalid_action_text(tmp_path, protected_config, field, value):
    protected_config["actions"]["test_action"][field] = value
    with pytest.raises(ConfigurationError, match=field):
        load(tmp_path, protected_config)


FIXTURES = Path(__file__).parent / "fixtures" / "permissions"


def fixture_json(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", fixture_json("invalid.json"))
def test_invalid_shared_variants(tmp_path, case):
    root = data = fixture_json("mail.json")
    *parents, key = case["path"].strip("/").split("/")
    for part in parents:
        data = data[int(part)] if isinstance(data, list) else data[part]
    if "value" in case:
        data[key] = case["value"]
    else:
        del data[key]
    with pytest.raises(ConfigurationError):
        load(tmp_path, root)


@pytest.mark.parametrize("name", ["duplicate.json", "malformed.txt"])
def test_invalid_raw_fixtures(name):
    with pytest.raises(ConfigurationError):
        Integration.load(FIXTURES / name)


def test_permissions_imported_only_when_declared():
    # This test module already imports PermissionConfig, so use a fresh interpreter.
    script = """
import sys
from pathlib import Path
from autohive_integrations_sdk import Integration

fixtures = Path(sys.argv[1])
module = "autohive_integrations_sdk.permissions"
assert module not in sys.modules
Integration.load(fixtures / "legacy.json")
assert module not in sys.modules
config = Integration.load(fixtures / "mail.json").config
assert isinstance(config.permissions, sys.modules[module].PermissionConfig)
"""
    subprocess.run(
        [sys.executable, "-c", script, str(FIXTURES.resolve())],
        cwd=Path(__file__).resolve().parents[1] / "src",
        check=True,
    )


def test_legacy_config_retains_auth_scopes():
    config = Integration.load(FIXTURES / "legacy.json").config
    assert config.permissions is None
    assert config.auth["scopes"] == ["messages.read"]


def test_config_preserves_control_order_labels_and_account_types(tmp_path):
    raw = fixture_json("mail.json")
    control = raw["permissions"]["controls"][0]
    control.pop("icon")
    control["account_types"] = ["business"]
    control["options"].reverse()
    control["options"][0]["display_name"] = "Unlimited"
    integration = load(tmp_path, raw)
    entry = integration.config.permissions.controls[0]
    assert entry.icon == "generic"
    assert entry.account_types == ("business",)
    assert entry.options[0].display_name == "Unlimited"


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c.update(account_types=["team", "team"]),
        lambda c: c.update(account_types="team"),
        lambda c: c["options"][0].update(account_types=["team"]),
        lambda c: c["options"][1].update(description="javascript:alert(1)"),
        lambda c: c["options"][1].update(groups=["read", "read"]),
        lambda c: c["options"][1].update(groups=[]),
        lambda c: c["options"].pop(),
        lambda c: c.update(icon="../files"),
        lambda c: c.update(options=None),
        lambda c: c.update(url="https://example.test"),
    ],
)
def test_invalid_control_metadata(change):
    data = definitions()
    change(data["controls"][0])
    with pytest.raises((ValueError, TypeError)):
        PermissionConfig.parse(data)


def test_reject_inconsistent_account_types():
    data = definitions()
    control = data["controls"][0]
    control["account_types"] = ["business"]
    control["options"][1]["account_types"] = ["personal"]
    with pytest.raises(ValueError, match="account_types"):
        PermissionConfig.parse(data)


@pytest.mark.parametrize("value", [None, [], "bad", float("nan")])
def test_invalid_contract_sections(tmp_path, protected_config, value):
    protected_config["actions"] = value
    with pytest.raises(ConfigurationError):
        load(tmp_path, protected_config)


@pytest.mark.parametrize(
    "field,value",
    [
        ("resource", "http://example.test"),
        ("resource", "https://example.test/../hidden"),
        ("resource", "https://example.test:99999"),
        ("scope", "read write"),
        ("scope", "javascript:alert(1)"),
        ("description", "https://example.test"),
    ],
)
def test_invalid_provider_definition(field, value):
    raw = definitions()
    raw["scopes"]["read"][field] = value
    with pytest.raises(ValueError):
        PermissionConfig.parse(raw)


def test_operation_requirements_cannot_span_resources():
    raw = definitions()
    raw["scopes"]["other"] = dict(raw["scopes"]["read"], resource="other")
    raw["groups"]["edit"]["scope_options"] = [["other"]]
    config = PermissionConfig.parse(raw)
    with pytest.raises(ValueError, match="one resource"):
        config.validate_requirements(["read", "edit"])


def test_controls_require_off_and_at_least_one_level():
    raw = definitions()
    control = raw["controls"][0]
    control["options"] = control["options"][1:]
    with pytest.raises(ValueError, match="requires off"):
        PermissionConfig.parse(raw)
    raw["controls"] = []
    with pytest.raises(ValueError, match="non-empty list"):
        PermissionConfig.parse(raw)
