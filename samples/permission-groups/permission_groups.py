"""Offline permission example. No HTTP requests or provider credentials."""

from pathlib import Path

from autohive_integrations_sdk import (
    ActionHandler,
    ActionResult,
    ConnectedAccountHandler,
    ConnectedAccountInfo,
    Integration,
    PollingTriggerHandler,
)

integration = Integration.load(Path(__file__).with_name("config.json"))


@integration.action("list_files")
class ListFiles(ActionHandler):
    async def execute(self, inputs, context):
        return ActionResult({"message": "Read files"})


@integration.action("update_file")
class UpdateFile(ActionHandler):
    async def execute(self, inputs, context):
        return ActionResult({"message": "File updated"})


@integration.action("copy_file")
class CopyFile(ActionHandler):
    async def execute(self, inputs, context):
        return ActionResult({"message": "File copied"})


@integration.polling_trigger("changes")
class Changes(PollingTriggerHandler):
    async def poll(self, inputs, last_poll_ts, context):
        return [{"id": "1", "data": {"name": "Example document"}}]


@integration.connected_account()
class Account(ConnectedAccountHandler):
    async def get_account_info(self, context):
        # Local identity only. No provider data access.
        return ConnectedAccountInfo(username="Example user")
