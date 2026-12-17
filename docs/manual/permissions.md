# Permission groups and selectable scopes

This contract is available in the SDK development source. It does not enable
platform selection, policy storage, consent, or provider grant reduction.
Deploy platform support and enforce a suitable minimum SDK version before
publishing integrations that use it. No release version is selected here.
The SDK validates declarations when loading the configuration. Direct SDK calls
do not check workspace policy or provider grants. The platform must authorize
each operation before it invokes the integration.

## Definitions

Add `permissions.version: 1` to opt in. Configurations without `permissions`
keep legacy behavior. `auth.scopes` retains its legacy meaning but is prohibited
with the new contract, even when empty. The platform owns baseline identity and
refresh access; these must be explained separately in its UI.

```json
{
  "permissions": {
    "version": 1,
    "scopes": {
      "files_read": {
        "resource": "https://api.example.com",
        "scope": "files:read",
        "display_name": "Read files"
      },
      "files_write": {
        "resource": "https://api.example.com",
        "scope": "files:write",
        "display_name": "Read and edit files"
      }
    },
    "groups": {
      "files.read": {
        "display_name": "Read files",
        "description": "Find and read files.",
        "scope_options": [["files_read"], ["files_write"]]
      },
      "files.edit": {
        "display_name": "Edit files",
        "scope_options": [["files_write"]]
      }
    },
    "controls": [{
      "id": "files", "display_name": "Documents", "icon": "files",
      "description": "Choose access to your files.",
      "account_types": ["personal", "team"],
      "options": [
        {"id": "off", "display_name": "Off", "groups": []},
        {"id": "basic", "display_name": "Basic", "groups": ["files.read"]},
        {"id": "manage", "display_name": "Manage", "groups": ["files.read", "files.edit"], "account_types": ["team"]}
      ]
    }],
    "connected_account": {"required_permission_groups": []}
  }
}
```

This is a configuration fragment with fictional provider scopes. Keep the normal
integration metadata, action descriptions, and input/output schemas. See the
[offline sample](../../samples/permission-groups/) for a complete runnable config.

| Field | Contract |
|---|---|
| `permissions.version` | Integer `1`; unknown versions fail loading. |
| `permissions.scopes` | Object keyed by stable local scope IDs. Each value requires non-empty `resource`, `scope`, and `display_name` strings. |
| `permissions.groups` | Object keyed by stable group IDs. Each value requires `display_name` and `scope_options`; `description` is optional. |
| `scope_options` | Non-empty list of non-empty local scope ID lists. Inner lists are AND; outer lists are OR. |
| `actions.<name>.required_permission_groups` | Explicit list with AND semantics, required on every new-contract action. |
| `actions.<name>.display_name` | Optional plain-text action label. |
| `polling_triggers.<name>.required_permission_groups` | Same explicit AND list, required on every new-contract poll. |
| `permissions.connected_account.required_permission_groups` | Explicit AND list required when registering a connected-account handler. |

Action and polling trigger descriptions must be non-empty strings. They can
include line breaks and comparisons such as `size < 1000`. Use a single line
of plain text for each optional `display_name`.

## Controls and levels

Supply a non-empty ordered array in `permissions.controls`. Each control requires
an integration-wide unique ID, a display name and ordered options. Each option
requires an ID unique within its control, a display name and an explicit list of
groups. Reserve `off` for the one option with no groups. It must always
be available. Include at least one other option. Never infer a selection from
the first option, the label, a rank or a wider provider token. Start new
optional controls at Off. Each group must appear in exactly one control but
can occur in several levels. Two levels cannot have the same set of groups.

Controls and options accept optional `account_types` lists of unique provider
account type IDs such as personal and team. Omission means all account types for a
control or inheritance for a level. An explicit list must be non-empty and
cannot expand a restricted control. Off inherits the control. The platform
must check applicability against the verified account before accepting a
selection. Runtime checks use effective policy and usable scopes independently
of presentation fields.

Use stable case-sensitive ASCII IDs starting with a letter or digit. Subsequent
characters may also include dots, underscores and hyphens. Labels and optional
descriptions on scopes, groups, controls and levels are plain printable text.
Render them as text. Do not include links or markup. Use scope descriptions to
explain the exact provider access. Use only local control icon keys from
`PERMISSION_ICONS` (generic, files, email, send, calendar, contacts, tasks).
Unknown keys fail validation. Missing icons and unavailable client assets use
generic. Keep integration branding separate.

Use one exact provider scope token per ID. Use a canonical HTTPS resource
with lowercase host or an opaque resource ID. Treat both values as data.
The platform must approve the provider, resource and scope combination.
Every alternative for a group and every group required by one operation must
use the same resource. Separate operations may target different resources.

Duplicate JSON keys in new-contract configurations, unknown fields inside
permission definitions, duplicate resource/scope pairs,
duplicate IDs in requirements/options, duplicate options, unresolved references,
invalid types, and empty options fail validation with `ConfigurationError`.
Different API resources remain distinct even if scope strings match. Do not
infer provider scope equivalence from spelling. There is no empty-option form
for an unscoped group in version 1. Use explicit `required_permission_groups: []`
for an operation with no selectable data permission. Missing or null requirements
are errors; they do not mean unrestricted access.

For example, set `list_files` to `["files.read"]`, `update_file` to
`["files.edit"]`, and `copy_file` to `["files.read", "files.edit"]`.
The last action needs both groups, even if a broad provider scope supports both.
Optional account enrichment must not force every workspace to enable data access.
Use identity claims with empty requirements where suitable, or declare the actual
requirements for account lookup.

## Read the configuration

Use `Integration.load(path).config` to inspect declarations without importing
handlers. The SDK imports the permission module only when the configuration
declares `permissions`. Legacy packages have `config.permissions is None`.
For direct access to the types, use `from autohive_integrations_sdk.permissions import PermissionConfig`.

```python
config = Integration.load("config.json").config
if config.permissions is not None:
    for name, action in config.actions.items():
        print(name, action.required_permission_groups)
    for group in config.permissions.groups.values():
        print(group.display_name, group.scope_options)
```

Read polling requirements from `config.polling_triggers` and account requirements
from `config.permissions.connected_account_required_groups`. For account lookup,
`None` means no declaration. An empty tuple means the author declared no required
groups.

At publication, the platform must validate the packaged `config.json` and store
the permission definitions and operation requirements for that integration version.

## Platform enforcement

Use one platform evaluator for action availability and dispatch. During discovery,
mark blocked actions as unavailable and return safe reasons. Before dispatch,
check the current caller, workspace, selected account, integration version,
operation requirements and policy again. Repeat the check for each account and on resume.
Apply the same rules to polling and connected-account lookup.

For each required group, verify that the workspace enabled it. At least one
complete scope option must be present in the intersection of workspace-allowed
and verified usable scopes for the same account and resource. A broad token
alone cannot enable a disabled group. Deny unknown operations and missing
policy, even when an operation declares an empty list. Never accept requirements
from tool inputs. Block dynamic calls unless the platform can identify and
authorize the exact operation before dispatch.

The platform owns consent and provider grant management. A local reduction
does not revoke a provider grant. A narrower token does not prove removal.
Handlers can use credentials directly. Review their provider calls against the
declared requirements.

To migrate, classify every operation, remove `auth.scopes` and test the parsed
configuration. Keep publication disabled until the platform enforces the contract
and checks SDK compatibility.
