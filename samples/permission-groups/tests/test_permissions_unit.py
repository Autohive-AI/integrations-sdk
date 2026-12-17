"""Offline sample checks against the development SDK checkout."""

import importlib.util
from pathlib import Path

import pytest

from autohive_integrations_sdk import ExecutionContext, ResultType

pytestmark = pytest.mark.unit
spec = importlib.util.spec_from_file_location(
    "permission_groups_demo", Path(__file__).parents[1] / "permission_groups.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
integration = module.integration


def test_manifest_describes_scope_alternatives_and_operations():
    manifest = integration.get_permission_manifest()
    assert manifest["groups"]["files.read"]["scope_options"] == [
        ["files_read"], ["files_write"]
    ]
    assert manifest["polling_triggers"]["changes"]["required_permission_groups"] == ["files.read"]
    assert manifest["connected_account"]["required_permission_groups"] == []


def test_ui_retains_multiple_required_groups():
    for group in integration.get_permission_groups():
        action = next(action for action in group.actions if action.name == "copy_file")
        assert action.required_permission_groups == ("files.read", "files.edit")


@pytest.mark.asyncio
async def test_sample_actions_use_standard_context():
    context = ExecutionContext()
    for name in ("list_files", "update_file", "copy_file"):
        assert (
            await integration.execute_action(name, {}, context)
        ).type == ResultType.ACTION


@pytest.mark.asyncio
async def test_sample_poll_and_local_identity():
    context = ExecutionContext()
    assert await integration.execute_polling_trigger("changes", {}, None, context)
    assert (
        await integration.get_connected_account(context)
    ).type == ResultType.CONNECTED_ACCOUNT
