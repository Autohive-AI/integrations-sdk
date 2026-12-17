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


def test_config_describes_scope_alternatives_and_operations():
    config = integration.config
    assert config.permissions.groups["files.read"].scope_options == (
        ("files_read",), ("files_write",)
    )
    assert config.polling_triggers["changes"].required_permission_groups == ("files.read",)
    assert config.permissions.connected_account_required_groups == ()
    assert config.actions["copy_file"].required_permission_groups == ("files.read", "files.edit")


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
