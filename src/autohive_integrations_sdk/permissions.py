"""Static permission definitions for platform discovery.

The platform evaluates these requirements at discovery and before dispatch.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any


def _text(value, path):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path} must be a non-empty string")
    return value


PERMISSION_ICONS = frozenset(
    {"generic", "email", "send", "files", "calendar", "contacts", "tasks"}
)
"""Local icon keys. Use generic if the icon is absent or unavailable."""


def _identifier(value, path):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", _text(value, path)):
        raise ValueError(f"{path} must be a stable identifier")
    return value


def _label(value, path):
    if not isinstance(value, str):
        raise TypeError(f"{path} must be a string")
    if not _text(value, path).isprintable() or re.search(
        r"[<>]|//|[a-z][\w+.-]*:(?=\S)|www\.|\]\(", value, re.IGNORECASE
    ):
        raise ValueError(f"{path} must be plain text without URLs or markup")
    return value


def _resource(value, path):
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", _text(value, path)):
        return value
    match = re.fullmatch(
        r"https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9_./~-]*)?", value
    )
    if match:
        host, port, suffix = match.groups()
        if (
            all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
                for part in host.split(".")
            )
            and (not port or int(port) <= 65535)
            and not {".", ".."}.intersection((suffix or "").split("/"))
        ):
            return value
    raise ValueError(f"{path} must be an HTTPS resource or an opaque ID")


def _description(data, path):
    return (
        _label(data["description"], f"{path}.description")
        if "description" in data
        else ""
    )


def _object(value, path, fields, required):
    if (
        not isinstance(value, dict)
        or set(value) - set(fields)
        or not set(required) <= set(value)
    ):
        raise ValueError(
            f"{path} must be an object with fields {fields}; required: {required}"
        )
    return value


def _ids(value, path, *, nonempty=False):
    if not isinstance(value, (list, tuple)) or (nonempty and not value):
        raise ValueError(
            f"{path} must be {'a non-empty' if nonempty else 'an explicit'} list"
        )
    result = tuple(_identifier(item, path) for item in value)
    if len(set(result)) != len(result):
        raise ValueError(f"{path} contains duplicates")
    return result


@dataclass(frozen=True)
class PermissionScope:
    """A stable local scope ID and its provider resource/scope pair."""

    id: str
    resource: str
    scope: str
    display_name: str
    description: str = ""


@dataclass(frozen=True)
class PermissionGroup:
    """One selectable capability. Options are OR-of-AND local scope IDs."""

    id: str
    display_name: str
    description: str
    scope_options: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class PermissionOption:
    """One selectable level. Group membership is explicit and never cumulative."""

    id: str
    display_name: str
    groups: tuple[str, ...]
    description: str = ""
    account_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class PermissionControl:
    """Ordered presentation metadata. Account types are provider-defined IDs."""

    id: str
    display_name: str
    options: tuple[PermissionOption, ...]
    description: str = ""
    icon: str = "generic"
    account_types: tuple[str, ...] = ()


def _account_types(data, path):
    return (
        _ids(data["account_types"], f"{path}.account_types", nonempty=True)
        if "account_types" in data
        else ()
    )


def _parse_controls(raw, groups):
    if not isinstance(raw, list) or not raw:
        raise ValueError("permissions.controls must be a non-empty list")
    controls = {}
    assigned = set()
    common = ("id", "display_name", "description", "account_types")
    for index, item in enumerate(raw):
        path = f"permissions.controls[{index}]"
        _object(
            item, path, (*common, "options", "icon"), ("id", "display_name", "options")
        )
        key = _identifier(item["id"], path)
        if key in controls:
            raise ValueError(f"Duplicate control {key}")
        icon = _identifier(item.get("icon", "generic"), f"{path}.icon")
        if icon not in PERMISSION_ICONS:
            raise ValueError(f"{path}.icon is not supported")
        accounts = _account_types(item, path)
        if not isinstance(item["options"], list):
            raise TypeError(f"{path}.options must be a list")
        options = {}
        selections = set()
        owned = set()
        for position, option in enumerate(item["options"]):
            field = f"{path}.options[{position}]"
            _object(
                option, field, (*common, "groups"), ("id", "display_name", "groups")
            )
            level = _identifier(option["id"], field)
            ids = _ids(option["groups"], f"{field}.groups")
            selection = frozenset(ids)
            if level in options or selection in selections:
                raise ValueError(f"{field} duplicates a level or selection")
            if not selection <= groups.keys() or selection & assigned:
                raise ValueError(
                    f"{field} contains unknown groups or conflicts with another control"
                )
            types = _account_types(option, field)
            if accounts and not set(types) <= set(accounts):
                raise ValueError(f"{field}.account_types exceeds the control")
            if (level == "off") != (not ids) or (level == "off" and types):
                raise ValueError(
                    f"{field} must reserve empty groups for unrestricted off"
                )
            options[level] = PermissionOption(
                level,
                _label(option["display_name"], field),
                ids,
                _description(option, field),
                types,
            )
            selections.add(selection)
            owned.update(ids)
        if "off" not in options or not owned:
            raise ValueError(f"{path} requires off and a non-empty selection")
        assigned.update(owned)
        controls[key] = PermissionControl(
            key,
            _label(item["display_name"], path),
            tuple(options.values()),
            _description(item, path),
            icon,
            accounts,
        )
    if assigned != groups.keys():
        raise ValueError("Every permission group must be reachable from a control")
    return tuple(controls.values())


@dataclass(frozen=True)
class PermissionConfig:
    """Validated version 1 definitions. Mapping values are read-only."""

    version: int
    scopes: Mapping[str, PermissionScope]
    groups: Mapping[str, PermissionGroup]
    connected_account_required_groups: tuple[str, ...] | None = None
    controls: tuple[PermissionControl, ...] = ()

    @classmethod
    def parse(cls, data: Any) -> "PermissionConfig":
        """Parse strict configuration; raise ValueError or TypeError on invalid definitions."""
        _object(
            data,
            "permissions",
            ("version", "scopes", "groups", "controls", "connected_account"),
            ("version", "scopes", "groups", "controls"),
        )
        if type(data["version"]) is not int or data["version"] != 1:
            raise ValueError("Unsupported permissions.version; expected 1")
        scopes = {}
        pairs = set()
        if not isinstance(data["scopes"], dict) or not isinstance(data["groups"], dict):
            raise TypeError("permissions scopes and groups must be objects")
        for key, value in data["scopes"].items():
            _identifier(key, "scope ID")
            _object(
                value,
                f"scope {key}",
                ("resource", "scope", "display_name", "description"),
                ("resource", "scope", "display_name"),
            )
            resource = _resource(value["resource"], f"{key}.resource")
            token = _text(value["scope"], f"{key}.scope")
            if not re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", token) or re.search(
                r"[<>]|^(?!https://).*//|^(javascript|data|vbscript|file):",
                token,
                re.IGNORECASE,
            ):
                raise ValueError(f"{key}.scope must be a single safe OAuth scope token")
            scope = PermissionScope(
                key,
                resource,
                token,
                _label(value["display_name"], f"{key}.display_name"),
                _description(value, key),
            )
            pair = (scope.resource, scope.scope)
            if pair in pairs:
                raise ValueError("Duplicate provider resource/scope pair")
            pairs.add(pair)
            scopes[key] = scope
        groups = {}
        for key, value in data["groups"].items():
            _identifier(key, "group ID")
            _object(
                value,
                f"group {key}",
                ("display_name", "description", "scope_options"),
                ("display_name", "scope_options"),
            )
            raw_options = value["scope_options"]
            if not isinstance(raw_options, list) or not raw_options:
                raise ValueError(f"{key}.scope_options must be a non-empty list")
            options = tuple(
                _ids(option, f"{key}.scope_options", nonempty=True)
                for option in raw_options
            )
            if len({frozenset(option) for option in options}) != len(options):
                raise ValueError(f"{key} has duplicate scope options")
            if any(scope not in scopes for option in options for scope in option):
                raise ValueError(f"{key} references an unknown scope")
            if len({scopes[s].resource for option in options for s in option}) != 1:
                raise ValueError(f"{key} must use one resource across all alternatives")
            groups[key] = PermissionGroup(
                key,
                _label(value["display_name"], f"{key}.display_name"),
                _description(value, key),
                options,
            )
        config = cls(
            1,
            MappingProxyType(scopes),
            MappingProxyType(groups),
            controls=_parse_controls(data["controls"], groups),
        )
        if "connected_account" in data:
            account = _object(
                data["connected_account"],
                "connected_account",
                ("required_permission_groups",),
                ("required_permission_groups",),
            )
            object.__setattr__(
                config,
                "connected_account_required_groups",
                config.validate_requirements(account["required_permission_groups"]),
            )
        return config

    def validate_requirements(self, value: Any) -> tuple[str, ...]:
        """Return immutable AND requirements, rejecting missing or unknown IDs."""
        groups = _ids(value, "required_permission_groups")
        if any(group not in self.groups for group in groups):
            raise ValueError("required_permission_groups references an unknown group")
        if len({self.group_resource(group) for group in groups}) > 1:
            raise ValueError("An operation must use one resource")
        return groups

    def group_resource(self, group: str) -> str:
        """Return the single resource shared by all alternatives for a group."""
        return self.scopes[self.groups[group].scope_options[0][0]].resource


@dataclass(frozen=True)
class PermissionAction:
    """An action in a group. Every listed required group remains mandatory."""

    name: str
    display_name: str
    description: str
    required_permission_groups: tuple[str, ...]


@dataclass(frozen=True)
class PermissionGroupActions:
    """UI/dependency view of a group, its scope definitions, and its actions.

    An action can occur in multiple groups. This is not an OR authorization
    list: retain its complete required_permission_groups in the selection UI.
    """

    id: str
    display_name: str
    description: str
    scope_options: tuple[tuple[str, ...], ...]
    scopes: tuple[PermissionScope, ...]
    actions: tuple[PermissionAction, ...]
