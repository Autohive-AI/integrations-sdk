"""Offline permission example. No HTTP requests or provider credentials."""

from pathlib import Path

from autohive_integrations_sdk import ActionHandler, ActionResult, Integration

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
