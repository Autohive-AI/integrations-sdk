# Permission groups and selectable scopes

This contract is available in the SDK development source. It does not enable
platform selection, policy storage, consent, or provider grant reduction.
Deploy platform support and enforce a suitable minimum SDK version before
publishing integrations that use it. No release version is selected here.
Older SDKs can ignore new configuration fields, so metadata alone cannot secure
execution on an old runtime.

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
| `actions.<name>.display_name` | Optional action label; group helper falls back to the action name. |
| `polling_triggers.<name>.required_permission_groups` | Same explicit AND list, required on every new-contract poll. |
| `permissions.connected_account.required_permission_groups` | Explicit AND list required when registering a connected-account handler. |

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

## Runtime policy

The trusted platform constructs a fresh typed policy for each execution and
resumed task. Never accept it from action inputs or arbitrary metadata.

```python
from autohive_integrations_sdk import ExecutionContext, PermissionContext

context = ExecutionContext(
    auth=auth_envelope,
    permissions=PermissionContext(
        allowed_groups={"files.read"},
        allowed_scopes={"files_read"},
        granted_scopes={"files_read", "files_write"},
        policy_version="workspace-policy-42",
    ),
)
```

The frozen object copies its collections to `frozenset`. It requires a non-empty
policy version. The SDK does not check that version against stored policy; the
platform must reject stale dispatches. All scopes here are local IDs.
`granted_scopes` means access the platform has verified as usable for this call.
It is not a provider grant inventory or evidence that unwanted grants were removed.
Version 1 rejects multi-resource operations.

The shared evaluator requires every operation group to be in `allowed_groups`.
For each group, one complete option must be in
`allowed_scopes & granted_scopes`. Satisfying different alternatives in those two
sets is insufficient. Unknown IDs do not provide access. The SDK never widens a
selection or starts consent. New-contract operations require a typed policy even
when their requirement list is empty.

Actions check before input conversion, handler construction, or handler execution.
Polling triggers and connected-account lookup check before handler construction
and requests. Missing policy, unknown groups, and unclassified runtime operations
fail closed. Legacy configurations retain their previous execution behavior.

## Discovery and UI helpers

Call `Integration.load(path).get_permission_manifest()` without importing handlers.
Legacy discovery returns `None`. Version 1 returns a fresh JSON object with sorted
map keys, ordered arrays, scope and group maps, controls, action and polling
maps and connected-account requirements. Null lookup means no declaration.
An empty requirement list means a reviewed exception that still requires a
policy. Missing optional descriptions become empty strings. Empty account type
arrays indicate inheritance in discovery output. This normalized view excludes
credentials, auth settings and schemas. It is not a replacement config file.
See the [shared fixtures](../../tests/fixtures/permissions/) for exact output.


```python
# Immutable group views include scope definitions AND their dependent actions.
groups = integration.get_permission_groups()
for group in groups:
    print(group.id, group.display_name, group.scope_options)
    for scope in group.scopes:
        print(scope.id, scope.display_name, scope.resource, scope.scope)
    for action in group.actions:
        print(action.name, action.display_name, action.required_permission_groups)

# Includes blocked actions and structured reasons, not only available actions.
availability = integration.get_action_availability(context)

# Trusted dynamic-operation code can apply additional catalogue requirements.
integration.require_permission_groups(context, "files.read", "files.edit")
```

`get_permission_groups()` returns `PermissionGroupActions` views. An action that
needs multiple groups appears in each group with its COMPLETE AND requirement
list. Selecting one row must not authorize it. Operations with empty requirements
belong to no group but remain in `get_action_availability()`. Legacy configurations
return an empty group tuple. Availability evaluates permission policy only; it
does not check registration, input schemas, or credential shape. Execution repeats
the same check before use.

`config.permissions` exposes all validated group and scope definitions plus
`connected_account_required_groups`; polling definitions also retain their
requirements. These dependencies let the platform build supported permission
plans. The SDK does not choose a least-privileged provider plan or rank alternatives.
Do not combine all options into a consent request. Validate a proposed selection
with the shared `evaluate_permissions()` helper for each required operation;
for selection-only validation, use selected scopes for both allowed and granted
sets, then separately check verified provider access before activation.

A dynamic discovery action may declare an empty static requirement list. Its
trusted executor must obtain each operation's requirements from the server-owned
catalogue and call the evaluator on every execution. Never accept requirements
from an agent. `evaluate_permissions(config, policy, None)` reports an unclassified
operation.

## Errors and wire compatibility

`PermissionDeniedError` has `reason`, `required_groups`, and `scope_options`.
`to_dict()` returns JSON-compatible safe details with code `permission_denied`.

| Reason | Meaning |
|---|---|
| `missing_policy` | A typed runtime policy is missing. |
| `unclassified_operation` | Runtime requirements are missing or malformed. |
| `unknown_group` | A required group has no trusted definition. |
| `group_disabled` | The workspace did not enable a required group. |
| `scope_disabled` | Allowed scopes contain no complete supported option. |
| `provider_access_missing` | Allowed/granted intersection contains no complete option; platform access review may be needed. |

Action denials return `IntegrationResult(type=ResultType.ACTION_ERROR, ...)`.
`result` is a `PermissionActionError`, a subclass of `ActionError`, with `message`,
`cost_usd` (None), `code` (`permission_denied`), and `details` (`to_dict()` output).
The lambda wrapper can continue to serialize the dataclass with `asdict()`.
Normal `ActionError` fields and serialization remain unchanged. No new result type
is introduced. Errors contain no tokens, credentials, or action inputs.
Polling, account lookup, and explicit requirement checks raise the typed error.
A dynamic check raised inside an action also becomes the same action error.
A denial requests platform review; it never automatically selects broader scopes
or starts provider consent.

## Platform responsibilities and limits

The platform owns selection UI, policy storage, authoritative dispatch checks,
current-version checks, account binding, consent, and provider grant management.
Group definitions expose dependencies; they do not implement these workflows.

A local reduction does not remove a provider grant. A narrower token does
not prove removal. Review all consumers before changing shared grants.

SDK permission checks do not sandbox trusted Python. Existing handlers can read
credentials and use `context.fetch()`. These checks cannot prove that a handler
uses only its declared endpoints. Integration code remains trusted and reviewed.
A controlled discovery service must keep its credentials behind its own executor.
Immutability prevents accidental policy edits, not arbitrary same-process Python.

To migrate, map endpoint-specific requirements, add explicit classifications to
all actions/polls/account lookup, remove `auth.scopes`, and supply typed policy
from the runtime. Add denial and scope-option tests. Enable publication only after
platform support and minimum-runtime enforcement are deployed. Existing version
pins are unchanged by this feature.
