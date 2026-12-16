"""Offline sample checks against the development SDK checkout."""

import importlib.util
from pathlib import Path

import pytest

from autohive_integrations_sdk import ExecutionContext, PermissionContext, ResultType

pytestmark = pytest.mark.unit
spec = importlib.util.spec_from_file_location(
    "permission_groups_demo", Path(__file__).parents[1] / "permission_groups.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
integration = module.integration


@pytest.mark.asyncio
async def test_read_workspace_with_broad_provider_access():
    context = ExecutionContext(
        permissions=PermissionContext(
            allowed_groups={"files.read"},
            allowed_scopes={"files_read"},
            granted_scopes={"files_read", "files_write"},
            policy_version="workspace-1",
        )
    )
    assert (
        await integration.execute_action("list_files", {}, context)
    ).type == ResultType.ACTION
    for name in ("update_file", "copy_file"):
        result = await integration.execute_action(name, {}, context)
        assert result.type == ResultType.ACTION_ERROR
        assert result.result.details["reason"] == "group_disabled"


def test_ui_retains_multiple_required_groups():
    for group in integration.get_permission_groups():
        action = next(action for action in group.actions if action.name == "copy_file")
        assert action.required_permission_groups == ("files.read", "files.edit")


@pytest.mark.asyncio
async def test_edit_workspace_selects_one_complete_scope_option():
    context = ExecutionContext(
        permissions=PermissionContext(
            allowed_groups={"files.read", "files.edit"},
            allowed_scopes={"files_write"},
            granted_scopes={"files_write"},
            policy_version="workspace-2",
        )
    )
    for name in ("list_files", "update_file", "copy_file"):
        assert (
            await integration.execute_action(name, {}, context)
        ).type == ResultType.ACTION


@pytest.mark.asyncio
async def test_sample_poll_and_local_identity():
    context = ExecutionContext(
        permissions=PermissionContext(
            ["files.read"], ["files_read"], ["files_read"], "1"
        )
    )
    assert await integration.execute_polling_trigger("changes", {}, None, context)
    context.permissions = PermissionContext([], [], [], "2")
    assert (
        await integration.get_connected_account(context)
    ).type == ResultType.CONNECTED_ACCOUNT
