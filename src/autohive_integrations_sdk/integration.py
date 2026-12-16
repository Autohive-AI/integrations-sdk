"""Autohive Integrations SDK — core module.

Provides the building blocks for creating Autohive integrations:

- `Integration` — load config and register action/trigger/connected-account handlers
- `ExecutionContext` — authenticated HTTP client passed to every handler
- `ActionHandler` — base class for action implementations (return `ActionResult`)
- `ConnectedAccountHandler` — base class for connected-account lookups (return `ConnectedAccountInfo`)
- `ActionResult` — standard return type wrapping action output data and optional billing cost
- `ActionError` — return type for expected application-level errors (bypasses output schema validation)
- `FetchResponse` — response object from ``context.fetch()`` with ``.status``, ``.headers``, and ``.data``
- `ConnectedAccountInfo` — structured account info returned by connected-account handlers
- `HTTPError` / `RateLimitError` — exceptions raised by ``context.fetch()`` for non-2xx responses

Typical usage::

    from autohive_integrations_sdk import Integration, ActionHandler, ActionResult, ExecutionContext

    integration = Integration.load()

    @integration.action("my_action")
    class MyAction(ActionHandler):
        async def execute(self, inputs, context):
            response = await context.fetch("https://api.example.com/resource")
            return ActionResult(data=response.data)
"""

# Standard Library Imports
from abc import ABC, abstractmethod
import asyncio
from dataclasses import dataclass, field, asdict
from datetime import timedelta
from enum import Enum
import json
import json as jsonX  # Keep alias to avoid conflict with 'json' parameter in fetch
import logging
import os
import re
import sys
from pathlib import Path
from typing import Dict, Any, List, Optional, Union, Type, TypeVar, Generic, ClassVar, Collection
from urllib.parse import urlencode

# Third-Party Imports
import aiohttp
from jsonschema import validate, Draft7Validator, RefResolver


# Local Imports
from autohive_integrations_sdk import __version__
from autohive_integrations_sdk.permissions import (
    _identifier, _label, PermissionContext, PermissionConfig, PermissionDeniedError,
    PermissionAvailability, PermissionAction, PermissionGroupActions, evaluate_permissions,
)
from autohive_integrations_sdk.files import (
    SCHEMA_STORE, FileTransferError, convert_file_inputs, convert_file_outputs,
)


def _schema_validator(schema: Dict[str, Any]) -> Draft7Validator:
    """A validator that resolves the SDK's own schema references without a network request."""
    return Draft7Validator(schema, resolver=RefResolver.from_schema(schema, store=dict(SCHEMA_STORE)))


# ---- Type Definitions ----
T = TypeVar('T')

_USER_AGENT_TOKEN_RE = re.compile(r"[^A-Za-z0-9!#$%&'*+.^_`|~-]+")


def _sanitize_user_agent_token(value: Any) -> str:
    """Return a safe User-Agent product token component."""
    token = _USER_AGENT_TOKEN_RE.sub("-", str(value)).strip("-")
    return token or "unknown"


DEFAULT_USER_AGENT = f"AutohiveIntegrationsSDK/{_sanitize_user_agent_token(__version__)}"
"""Default User-Agent sent by ``ExecutionContext.fetch()`` when not overridden."""

# ---- Auth Types ----
class AuthType(Enum):
    """Authentication strategy used by an integration.

    The platform stores the auth type alongside credentials and passes both
    to ``ExecutionContext``.  ``context.fetch()`` uses the type to decide
    whether to auto-inject an ``Authorization`` header.

    Members:
        PlatformOauth2: Platform-managed OAuth 2.0 — the platform handles the
            token lifecycle and injects ``Bearer <access_token>`` automatically.
        PlatformTeams: Platform-managed Microsoft Teams auth.
        ApiKey: A single API key provided by the user.
        Basic: Username/password (HTTP Basic) credentials.
        Custom: Free-form credential fields defined by the integration's
            ``config.json`` auth schema.  The integration is responsible for
            reading individual fields from ``context.auth``.
    """
    PlatformOauth2 = "PlatformOauth2"
    PlatformTeams = "PlatformTeams"
    ApiKey = "ApiKey"
    Basic = "Basic"
    Custom = "Custom"

class ResultType(Enum):
    """Type of result being returned"""
    ACTION = "action"
    ACTION_ERROR = "action_error"
    CONNECTED_ACCOUNT = "connected_account"
    ERROR = "error"
    VALIDATION_ERROR = "validation_error"

# ---- Exceptions ----
class ValidationError(Exception):
    """Raised when SDK validation fails.

    This covers several cases:

    - Action inputs don't match the ``input_schema`` in ``config.json``
    - Action outputs don't match the ``output_schema``
    - Auth credentials don't match the ``auth.fields`` schema
    - An action handler returns something other than ``ActionResult``
    - A handler name isn't registered
    """
    def __init__(self, message: str, schema: str = None, inputs: str = None, source: str = "legacy"):
        self.schema = schema
        """The schema that failed validation"""
        self.inputs = inputs
        """The data that failed validation"""
        self.message = message
        """The error message"""
        self.source = source
        """Where the validation failed: 'input', 'output', 'auth', or 'legacy' (pre-versioning default)"""
        super().__init__(message)

class ConfigurationError(Exception):
    """Raised when integration configuration is invalid"""
    pass

class HTTPError(Exception):
    """Raised by ``ExecutionContext.fetch()`` for non-2xx HTTP responses (except 429).

    Response headers are available on ``headers`` for integrations that need
    to inspect them. They are never included in the exception message, so
    return only the specific header values a caller needs. Header names
    should be matched case-insensitively.
    """
    def __init__(
        self,
        status: int,
        message: str,
        response_data: Any = None,
        *,
        headers: Optional[Dict[str, str]] = None,
    ):
        self.status = status
        """Status code"""
        self.message = message
        """Error message"""
        self.response_data = response_data
        """Response data"""
        self.headers = dict(headers) if headers is not None else {}
        """Response headers (empty when not provided)"""
        super().__init__(f"HTTP {status}: {message}")

class RateLimitError(HTTPError):
    """Raised by ``ExecutionContext.fetch()`` on HTTP 429 (Too Many Requests).

    Attributes:
        retry_after: Seconds to wait before retrying, taken from the
            ``Retry-After`` response header (defaults to 60 if absent).
    """
    def __init__(self, retry_after: int, *args, **kwargs):
        self.retry_after = retry_after
        """Seconds to wait before retrying."""
        super().__init__(*args, **kwargs)

# ---- Result Classes ----
@dataclass
class FetchResponse:
    """Response object returned by ``ExecutionContext.fetch()``.

    Wraps the full HTTP response so callers can inspect status codes and
    headers in addition to the parsed body.

    Attributes:
        status: HTTP status code (e.g. ``200``, ``201``).
        headers: Response headers as a plain ``dict``.
        data: Parsed JSON (``dict``/``list``) when the response is
            ``application/json``, otherwise the raw response text.
            ``None`` for empty 200/201/204 responses.
    """
    status: int
    headers: Dict[str, str]
    data: Any

@dataclass
class ActionResult:
    """Result returned by action handlers.

    This class encapsulates the data returned by an action along with optional
    billing information for cost tracking.

    Args:
        data: The actual result data from the action
        cost_usd: Optional USD cost for billing purposes

    Example:
        ```python
        return ActionResult(
            data={"message": "Success", "result": 42},
            cost_usd=0.05
        )
        ```
    """
    data: Any
    cost_usd: Optional[float] = None

@dataclass
class ActionError:
    """Error result returned by action handlers for expected/application-level errors.

    When returned from an action handler, output schema validation is skipped
    and the error is returned to the caller as a ResultType.ACTION_ERROR result.

    Args:
        message: Human-readable error message
        cost_usd: Optional USD cost incurred before the error occurred

    Example:
        ```python
        return ActionError(
            message="User not found",
            cost_usd=0.01
        )
        ```
    """
    message: str
    cost_usd: Optional[float] = None

@dataclass
class PermissionActionError(ActionError):
    """Permission denial in the existing ACTION_ERROR envelope.

    Only this subclass adds code/details. Legacy ActionError serialization is
    unchanged. Details contain reason, all required groups, and scope options.
    """
    code: str = "permission_denied"
    details: Optional[Dict[str, Any]] = None


@dataclass
class ConnectedAccountInfo:
    """Account metadata returned by a ``ConnectedAccountHandler``.

    The platform calls the connected-account handler after a user links
    their external account.  The returned info is displayed in the
    Autohive UI (avatar, name, email, etc.).

    All fields are optional — populate whichever ones the external API provides.
    """
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    username: Optional[str] = None
    user_id: Optional[str] = None
    avatar_url: Optional[str] = None
    organization: Optional[str] = None

@dataclass
class IntegrationResult:
    """Result format sent from lambda wrapper to backend.

    This class represents the standardized format that the lambda wrapper
    sends to the Autohive backend, including SDK version and type-specific data.

    Args:
        version: SDK version (auto-populated)
        type: Type of result payload (ResultType enum: ACTION, CONNECTED_ACCOUNT, ERROR)
        result: The result object - ActionResult for actions, ActionError for
                application-level action errors, or ConnectedAccountInfo for
                connected accounts.
                The lambda wrapper serializes these to dicts using asdict().

    Note:
        This type is returned by Integration methods and serialized by the lambda wrapper.
        Integration developers should use ActionResult for action handlers and
        ActionError for expected error conditions.
    """
    version: str
    type: ResultType
    result: Union[ActionResult, ActionError, ConnectedAccountInfo]

# ---- Configuration Classes ----

@dataclass
class Parameter:
    """Definition of a parameter"""
    name: str
    type: str
    description: str
    enum: Optional[List[str]] = None
    required: bool = True
    default: Any = None

@dataclass
class SchemaDefinition:
    """Base class for components that have input/output schemas"""
    name: str
    description: str
    input_schema: List[Parameter]
    output_schema: Optional[Dict[str, Any]] = None

@dataclass
class Action(SchemaDefinition):
    """An action schema, optional UI label, and explicit AND group requirements."""
    required_permission_groups: Optional[tuple[str, ...]] = None
    display_name: Optional[str] = None

@dataclass
class PollingTrigger(SchemaDefinition):
    """Definition of a polling trigger"""
    polling_interval: timedelta = field(default_factory=timedelta)
    required_permission_groups: Optional[tuple[str, ...]] = None
    display_name: Optional[str] = None

@dataclass
class IntegrationConfig:
    """Configuration for an integration"""
    name: str
    version: str
    description: str
    auth: Dict[str, Any]
    actions: Dict[str, Action]
    polling_triggers: Dict[str, PollingTrigger]
    permissions: Optional[PermissionConfig] = None

# ---- Base Handler Classes ----
class ActionHandler(ABC):
    """Base class for action handlers.

    Subclass this and implement ``execute()`` to handle a specific action.
    Register it with the ``@integration.action("action_name")`` decorator.

    Example::

        @integration.action("get_user")
        class GetUser(ActionHandler):
            async def execute(self, inputs, context):
                user = (await context.fetch(f"https://api.example.com/users/{inputs['id']}")).data
                return ActionResult(data=user)
    """
    @abstractmethod
    async def execute(self, inputs: Dict[str, Any], context: 'ExecutionContext') -> Any:
        """Run the action logic.

        Args:
            inputs: Validated action inputs matching the ``input_schema`` from ``config.json``.
            context: Execution context providing ``fetch()``, ``auth``, and logging.

        Returns:
            An ``ActionResult`` containing the output data and optional ``cost_usd``.
        """
        pass

class PollingTriggerHandler(ABC):
    """Base class for polling trigger handlers"""
    @abstractmethod
    async def poll(self, inputs: Dict[str, Any], last_poll_ts: Optional[str], context: 'ExecutionContext') -> List[Dict[str, Any]]:
        """Execute the polling trigger"""
        pass

class ConnectedAccountHandler(ABC):
    """Base class for connected-account handlers.

    The platform calls this after a user links their external account.
    The returned ``ConnectedAccountInfo`` is shown in the Autohive UI.

    Register with the ``@integration.connected_account()`` decorator.

    Example::

        @integration.connected_account()
        class MyAccountHandler(ConnectedAccountHandler):
            async def get_account_info(self, context):
                me = (await context.fetch("https://api.example.com/me")).data
                return ConnectedAccountInfo(
                    email=me["email"],
                    first_name=me["first_name"],
                    last_name=me["last_name"],
                )
    """
    @abstractmethod
    async def get_account_info(self, context: 'ExecutionContext') -> ConnectedAccountInfo:
        """Fetch account metadata from the external service.

        For platform OAuth integrations, ``context.fetch()`` auto-injects
        the Bearer token — no manual auth handling needed.

        Returns:
            A ``ConnectedAccountInfo`` with whichever fields the API provides.
        """
        pass

# ---- Core SDK Classes ----
class ExecutionContext:
    """Context provided to integration handlers for making authenticated HTTP requests.

    Manages an ``aiohttp`` session with automatic retries, error handling,
    default ``User-Agent`` handling, and optional Bearer-token injection for
    platform OAuth integrations.

    Use as an async context manager::

        async with ExecutionContext(auth=auth) as context:
            result = await integration.execute_action("my_action", inputs, context)

    Args:
        auth: Authentication data.  This is always the platform auth envelope
            ``{"auth_type": "...", "credentials": {...}}``.  The ``credentials``
            object matches the ``auth.fields`` schema in ``config.json``.  Local
            tests must use the same wrapped shape (e.g.
            ``{"auth_type": "Custom", "credentials": {"api_key": "..."}}``); flat
            auth is not supported.  Handlers should read
            individual credentials via ``context.auth["credentials"]`` (for
            example ``context.auth["credentials"].get("api_key", "")``); strict
            validation guarantees this shape exists before a handler runs.
        request_config: Override default ``max_retries`` (3) and ``timeout`` (30 s).
        permissions: Typed workspace policy, supplied only by the trusted runtime.
            Required for versioned permission configurations, including unscoped actions.
            SDK checks do not sandbox trusted Python with token or fetch access.
        metadata: Arbitrary metadata forwarded to handlers.
        logger: Custom logger; falls back to ``logging.getLogger(__name__)``.
        file_transport: How the SDK moves large files.  The platform sets it; integration
            code does not.  ``upload`` is the grant for output files,
            ``{"url", "fields", "keyPrefix", "maxBytes"}``; without it, an output file
            larger than the inline limit fails.  ``input_url_filter`` is a function that
            takes the URL of an input file and returns the URL to download, or ``None``
            to refuse it.
    """
    def __init__(
        self,
        auth: Dict[str, Any] = {}, 
        request_config: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        logger: Optional[logging.Logger] = None,
        file_transport: Optional[Dict[str, Any]] = None,
        *,
        permissions: Optional[PermissionContext] = None,
    ):
        if permissions is not None and not isinstance(permissions, PermissionContext):
            raise TypeError("permissions must be a PermissionContext")
        self.permissions = permissions
        """Immutable effective policy from the trusted platform, or None for legacy execution."""
        self.auth = auth
        """Authentication configuration"""
        self.file_transport = file_transport or {}
        """File transport configuration from the platform"""
        self.config = request_config or {"max_retries": 3, "timeout": 30}
        """Request configuration"""
        self.metadata = metadata or {}
        """Additional metadata"""
        self.logger = logger or logging.getLogger(__name__)
        """Logger instance"""
        self._session: Optional[aiohttp.ClientSession] = None
        self._uploaded_file_keys: set = set()
        self._integration_name: Optional[str] = None
        self._integration_version: Optional[str] = None

    async def __aenter__(self):
        if not self._session:
            self._session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._session:
            await self._session.close()
            self._session = None

    def _ensure_session(self) -> aiohttp.ClientSession:
        if not self._session:
            self._session = aiohttp.ClientSession()
        return self._session

    def _default_headers(
            self,
            headers: Optional[Dict[str, str]],
            user_agent: Optional[str],
            send_auth: bool = True,
    ) -> Dict[str, str]:
        """The headers the SDK adds to a request: ``User-Agent`` and, for platform OAuth, the token.

        ``headers`` are the caller's own. They are not included in the result; a header the
        caller gave is left out here, so that the caller's value wins when the two are merged.
        """
        final_headers = {}

        if not any(key.lower() == "user-agent" for key in (headers or {})):
            final_headers["User-Agent"] = user_agent or self._build_default_user_agent()

        # Header names are not case-sensitive, so "authorization" from the caller counts too.
        has_authorization = any(key.lower() == "authorization" for key in (headers or {}))
        if send_auth and self.auth and not has_authorization:
            auth_type = AuthType(self.auth.get("auth_type", "PlatformOauth2"))
            credentials = self.auth.get("credentials", {})

            if auth_type == AuthType.PlatformOauth2 and "access_token" in credentials:
                final_headers["Authorization"] = f"Bearer {credentials['access_token']}"

        return final_headers

    @staticmethod
    def _url_with_params(url: str, params: Optional[Dict[str, Any]]) -> str:
        """Add query parameters to a URL. A dict or list value is sent as JSON; ``None`` is left out."""
        if not params:
            return url
        flat_params = {}
        for key, value in params.items():
            if isinstance(value, (dict, list)):
                flat_params[key] = jsonX.dumps(value)
            elif value is not None:
                flat_params[key] = str(value)
        query_string = urlencode(flat_params)
        return f"{url}{'&' if '?' in url else '?'}{query_string}"

    def _set_integration_identity(self, name: Optional[str], version: Optional[str]) -> None:
        """Attach integration identity for SDK-generated request metadata."""
        self._integration_name = name
        self._integration_version = version

    def _build_default_user_agent(self) -> str:
        if self._integration_name and self._integration_version:
            integration_token = (
                f"{_sanitize_user_agent_token(self._integration_name)}/"
                f"{_sanitize_user_agent_token(self._integration_version)}"
            )
            return f"{DEFAULT_USER_AGENT} {integration_token}"

        return DEFAULT_USER_AGENT

    async def fetch(
            self,
            url: str,
            method: str = "GET",
            params: Optional[Dict[str, Any]] = None,
            data: Any = None,
            json: Any = None,
            headers: Optional[Dict[str, str]] = None,
            content_type: Optional[str] = None,
            timeout: Optional[int] = None,
            retry_count: int = 0,
            user_agent: Optional[str] = None,
            send_auth: bool = True,
            accept_statuses: Optional[Collection[int]] = None,
    ) -> FetchResponse:
        """Make an HTTP request with automatic retries and error handling.

        If no ``User-Agent`` header is provided, a default SDK ``User-Agent`` is
        added.  When the request is made inside a handler executed by
        ``Integration``, the integration's ``config.json`` name and version are
        included.  Pass ``user_agent`` to set a per-request value more easily.
        Explicit ``User-Agent`` headers always take precedence.

        For **platform OAuth** integrations (``auth_type == "PlatformOauth2"``),
        a ``Bearer`` token is auto-injected from ``auth.credentials.access_token``
        unless an ``Authorization`` header is explicitly provided or ``send_auth``
        is false.

        Retries up to ``max_retries`` (default 3) on transient network errors
        with exponential back-off.  HTTP 429 responses raise ``RateLimitError``
        immediately (no automatic retry).

        Args:
            url: The URL to request.
            method: HTTP method (``"GET"``, ``"POST"``, ``"PUT"``, etc.).
            params: Query parameters appended to the URL.  Nested dicts/lists
                are JSON-serialized automatically.
            data: Raw request body.  Encoding depends on ``content_type``.
            json: JSON-serializable payload.  Sets ``content_type`` to
                ``application/json`` automatically.
            headers: Additional HTTP headers.  Merged *after* any auto-injected
                auth header, so explicit ``Authorization`` and ``User-Agent``
                values take precedence.
            user_agent: Convenience override for the request ``User-Agent``.
                Ignored when ``headers`` already contains a ``User-Agent`` key.
            content_type: ``Content-Type`` header value.
            timeout: Per-request timeout in seconds (overrides ``request_config``).
            retry_count: Internal — current retry attempt number.
            send_auth: Set to false to send no platform OAuth token.  Use it for a
                URL that carries its own authorisation, such as a pre-signed
                upload URL, which can reject a request that has a token.
            accept_statuses: Non-2xx status codes to return as a normal
                ``FetchResponse`` instead of raising ``HTTPError``.  For example,
                a resumable upload can answer ``308`` between chunks.  When a
                redirect status (3xx) is accepted, this request follows no
                redirect, so that the accepted response is the one returned.
                Any other redirect status then raises ``HTTPError``.

        Returns:
            A ``FetchResponse`` containing the HTTP status code, response
            headers, and parsed body data.

        Raises:
            RateLimitError: On HTTP 429 with the ``Retry-After`` value.
            HTTPError: On any other non-2xx status that is not in ``accept_statuses``.
        """
        self._ensure_session()

        # Prepare request
        if json is not None:
            data = json
            content_type = "application/json"

        final_headers = self._default_headers(headers, user_agent, send_auth)

        if content_type:
            final_headers["Content-Type"] = content_type
        if headers:
            final_headers.update(headers)

        # Nested dictionary and list parameters are sent as JSON
        url = self._url_with_params(url, params)

        # Prepare body
        if data is not None:
            if content_type == "application/json":
                data = jsonX.dumps(data)
            elif content_type == "application/x-www-form-urlencoded":
                data = urlencode(data) if isinstance(data, dict) else data

        # Store the original timeout numeric value
        original_timeout = timeout or self.config["timeout"]

        # Convert the numeric timeout to a ClientTimeout instance for this request
        client_timeout = aiohttp.ClientTimeout(total=original_timeout)

        # A redirect that is followed is never seen here. When the caller accepts a redirect
        # status, the response with that status must come back, so nothing is followed.
        follow_redirects = not any(300 <= status < 400 for status in (accept_statuses or ()))

        try:
            async with self._session.request(
                method=method,
                url=url,
                data=data,
                headers=final_headers,
                timeout=client_timeout,
                ssl=True,
                allow_redirects=follow_redirects
            ) as response:
                content_type = response.headers.get("Content-Type", "")

                # When redirects are followed, a 3xx that arrives here has no redirect to follow,
                # and it is returned as before. When they are not followed, a redirect status is
                # a success only if the caller accepts that status.
                success = response.ok if follow_redirects else 200 <= response.status < 300
                accepted = success or response.status in (accept_statuses or ())

                if response.status == 429 and not accepted:  # Rate limit
                    retry_after = int(response.headers.get("Retry-After", 60))
                    raise RateLimitError(
                        retry_after,
                        response.status,
                        "Rate limit exceeded",
                        await response.text(),
                        headers=dict(response.headers),
                    )

                try:
                    if "application/json" in content_type:
                        result = await response.json()
                    else:
                        result = await response.text()
                        if not result and response.status in {200, 201, 204}:
                            result = None
                except Exception as e:
                    self.logger.error(f"Error parsing response: {e}")
                    result = await response.text()

                response_headers = dict(response.headers)

                if not accepted:
                    print(f"HTTP error encountered. Status: {response.status}. Result: {result}")
                    raise HTTPError(
                        response.status,
                        str(result),
                        result,
                        headers=response_headers,
                    )

                return FetchResponse(
                    status=response.status,
                    headers=response_headers,
                    data=result,
                )

        except RateLimitError:
            raise
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            # Don't want to send this to Raygun here because this will be retried.
            print(f"Error encountered: {e}. Retry count: {retry_count}. Backing off.")
            if retry_count < self.config["max_retries"]:
                await asyncio.sleep(2 ** retry_count)  # Exponential backoff
                print("Retrying request...")
                # Use original_timeout (numeric) for recursive calls
                return await self.fetch(
                    url, method, params, data, json,
                    headers, content_type, original_timeout, retry_count + 1,
                    user_agent=user_agent,
                    send_auth=send_auth,
                    accept_statuses=accept_statuses,
                )
            else:
                print("Max retries reached. Raising error.")
                raise
        except Exception as e:
            self.logger.error(f"Unexpected error during {method} {url}: {e}")
            print(f"Unexpected error encountered: {e}")
            raise


class Integration:
    """Base integration class with handler registration and execution.
    
    This class manages the integration configuration, handler registration,
    and provides methods to execute actions and triggers.
    
    Args:
        config: Integration configuration
        
    Attributes:
        config: Integration configuration
    """

    def __init__(self, config: IntegrationConfig):
        self.config = config
        """Integration configuration"""
        if config.permissions is not None:
            if "scopes" in config.auth:
                raise ConfigurationError("permissions cannot be combined with auth.scopes")
            try:
                for operations in (config.actions, config.polling_triggers):
                    for name, operation in operations.items():
                        _identifier(name, "operation name")
                        _label(operation.description, f"{name}.description")
                        if operation.display_name is not None:
                            _label(operation.display_name, f"{name}.display_name")
                        operation.required_permission_groups = config.permissions.validate_requirements(
                            operation.required_permission_groups
                        )
            except (ValueError, TypeError) as error:
                raise ConfigurationError(str(error)) from error
        self._action_handlers: Dict[str, Type[ActionHandler]] = {}
        """Action handlers"""
        self._polling_handlers: Dict[str, Type[PollingTriggerHandler]] = {}
        """Polling handlers"""
        self._connected_account_handler: Optional[Type[ConnectedAccountHandler]] = None
        """Connected account handler"""

    @classmethod
    def load(cls, config_path: Union[str, Path] = None) -> 'Integration':
        """Load an integration from its ``config.json``.

        Args:
            config_path: Explicit path to ``config.json``.  When omitted the
                SDK resolves the path relative to its own package location,
                which works when the SDK is vendored via
                ``pip install --target dependencies``.  Multi-file integrations
                that use ``actions/`` sub-packages should pass an explicit path
                (e.g. ``Integration.load("config.json")``).

        Returns:
            A fully initialised ``Integration`` ready for handler registration.

        Raises:
            ConfigurationError: If the file is missing or contains invalid JSON.
        """
        if config_path is None:
            config_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'config.json')
        
        config_path = Path(config_path)

        if not config_path.exists():
            raise ConfigurationError(f"Configuration file not found: {config_path}")

        duplicate_keys = []
        constants = []

        def non_json_constant(value):
            constants.append(value)
            return float(value)

        def config_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    duplicate_keys.append(key)
                result[key] = value
            return result

        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config_data = json.load(f, object_pairs_hook=config_object, parse_constant=non_json_constant)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ConfigurationError(f"Invalid JSON configuration: {e}") from e

        if not isinstance(config_data, dict):
            raise ConfigurationError("Configuration must be a JSON object")
        permissions = None
        if "permissions" in config_data:
            if constants:
                raise ConfigurationError("Invalid JSON constant in permission configuration")
            if not isinstance(config_data.get("auth", {}), dict):
                raise ConfigurationError("auth must be an object")
            for section in ("actions", "polling_triggers"):
                operations = config_data.get(section, {})
                if not isinstance(operations, dict):
                    raise ConfigurationError(f"{section} must be an object")
                for name, operation in operations.items():
                    if not isinstance(operation, dict) or operation.get("display_name", "") is None:
                        raise ConfigurationError(f"Invalid {section}.{name} or display_name")

            if duplicate_keys:
                raise ConfigurationError("Duplicate JSON keys in permission-contract configuration")
            try:
                permissions = PermissionConfig.parse(config_data["permissions"])
            except (ValueError, TypeError) as error:
                raise ConfigurationError(str(error)) from error

        try:
            # Parse configuration sections
            actions = cls._parse_actions(config_data.get("actions", {}))
            polling_triggers = cls._parse_polling_triggers(config_data.get("polling_triggers", {}))

            config = IntegrationConfig(
                name=config_data["name"],
                version=config_data["version"],
                description=config_data["description"],
                auth=config_data.get("auth", {}),
                actions=actions,
                polling_triggers=polling_triggers,
                permissions=permissions,
            )
        except (KeyError, IndexError, TypeError, ValueError, OverflowError, AttributeError) as error:
            raise ConfigurationError(f"Invalid integration configuration: {error}") from error

        return cls(config)

    @staticmethod
    def _parse_interval(interval_str: str) -> timedelta:
        """Parse interval string into timedelta"""
        unit = interval_str[-1].lower()
        value = int(interval_str[:-1])

        if unit == 's':
            return timedelta(seconds=value)
        elif unit == 'm':
            return timedelta(minutes=value)
        elif unit == 'h':
            return timedelta(hours=value)
        elif unit == 'd':
            return timedelta(days=value)
        else:
            raise ConfigurationError(f"Invalid interval format: {interval_str}")

    @classmethod
    def _parse_actions(cls, actions_config: Dict[str, Any]) -> Dict[str, Action]:
        """Parse action configurations"""
        actions = {}
        for name, data in actions_config.items():
            actions[name] = Action(
                name=name,
                description=data["description"],
                input_schema=data["input_schema"],
                output_schema=data["output_schema"],
                required_permission_groups=data.get("required_permission_groups"),
                display_name=data.get("display_name"),
            )

        return actions

    @classmethod
    def _parse_polling_triggers(cls, triggers_config: Dict[str, Any]) -> Dict[str, PollingTrigger]:
        """Parse polling trigger configurations"""
        triggers = {}
        for name, data in triggers_config.items():
            interval = cls._parse_interval(data["polling_interval"])

            triggers[name] = PollingTrigger(
                name=name,
                description=data["description"],
                polling_interval=interval,
                input_schema=data["input_schema"],
                output_schema=data["output_schema"],
                required_permission_groups=data.get("required_permission_groups"),
                display_name=data.get("display_name"),
            )

        return triggers

    def action(self, name: str):
        """Decorator to register an action handler.
        
        Args:
            name: Name of the action to register
            
        Returns:
            Decorator function
            
        Raises:
            ConfigurationError: If action is not defined in config
            
        Example:
            ```python
            @integration.action("my_action")
            class MyActionHandler(ActionHandler):
                async def execute(self, inputs, context):
                    # Implementation
                    return result
            ```
        """
        def decorator(handler_class: Type[ActionHandler]):
            if name not in self.config.actions:
                raise ConfigurationError(f"Action '{name}' not defined in config")
            self._action_handlers[name] = handler_class
            return handler_class
        return decorator

    def polling_trigger(self, name: str):
        """Decorator to register a polling trigger handler
        
        Args:
            name: Name of the polling trigger to register
            
        Returns:
            Decorator function
        
        Raises:
            ConfigurationError: If polling trigger is not defined in config

        Example:
            ```python
            @integration.polling_trigger("my_polling_trigger")
            class MyPollingTriggerHandler(PollingTriggerHandler):
                async def poll(self, inputs, last_poll_ts, context):
                    # Implementation
                    return result
            ```
        """
        def decorator(handler_class: Type[PollingTriggerHandler]):
            if name not in self.config.polling_triggers:
                raise ConfigurationError(f"Polling trigger '{name}' not defined in config")
            self._polling_handlers[name] = handler_class
            return handler_class
        return decorator

    def connected_account(self):
        """Decorator to register a connected account handler
        
        Returns:
            Decorator function

        Example:
            ```python
            @integration.connected_account()
            class MyConnectedAccountHandler(ConnectedAccountHandler):
                async def get_account_info(self, context):
                    # Implementation
                    return {"email": "user@example.com", "name": "John Doe"}
            ```
        """
        def decorator(handler_class: Type[ConnectedAccountHandler]):
            if self.config.permissions is not None and self.config.permissions.connected_account_required_groups is None:
                raise ConfigurationError("permissions.connected_account.required_permission_groups is required")
            self._connected_account_handler = handler_class
            return handler_class
        return decorator

    def _require_permissions(self, context: ExecutionContext, required_groups) -> None:
        availability = evaluate_permissions(self.config.permissions, getattr(context, "permissions", None), required_groups)
        if availability.error is not None:
            raise availability.error

    def require_permission_groups(self, context: ExecutionContext, *group_ids: str) -> None:
        """Check trusted operation requirements through the shared evaluator.

        Dynamic executors must obtain requirements from a trusted catalogue on
        every call. Agent-supplied requirements cannot authorize an operation.
        Legacy configurations have no permission contract and retain behavior.
        """
        self._require_permissions(context, group_ids)

    def get_action_availability(self, context: ExecutionContext) -> Dict[str, PermissionAvailability]:
        """Return policy availability for every configured action, including denials.

        This does not check handler registration, input schemas, or credentials.
        Execution uses the same evaluator and always checks policy again.
        """
        return {
            name: evaluate_permissions(self.config.permissions, getattr(context, "permissions", None), action.required_permission_groups)
            for name, action in self.config.actions.items()
        }

    def get_permission_manifest(self) -> Optional[Dict[str, Any]]:
        """Return detached JSON data for static discovery, or None for legacy packages.

        Maps use sorted IDs. Lists retain author order. A null connected_account
        means no lookup is declared. No registration or execution is required.
        """
        config = self.config.permissions
        if config is None:
            return None

        def definitions(items):
            result = {}
            for key, item in items.items():
                fields = asdict(item)
                del fields["id"]
                result[key] = fields
            return result

        def operations(items):
            return {
                key: {
                    "display_name": item.display_name or key,
                    "description": item.description,
                    "required_permission_groups": item.required_permission_groups,
                }
                for key, item in items.items()
            }

        account = config.connected_account_required_groups
        manifest = {
            "version": config.version,
            "scopes": definitions(config.scopes),
            "groups": definitions(config.groups),
            "controls": [asdict(control) for control in config.controls],
            "actions": operations(self.config.actions),
            "polling_triggers": operations(self.config.polling_triggers),
            "connected_account": None if account is None else {"required_permission_groups": account},
        }
        return json.loads(json.dumps(manifest, sort_keys=True))

    def get_permission_groups(self) -> tuple[PermissionGroupActions, ...]:
        """Return selectable groups WITH action and scope dependencies for a UI.

        Includes labels, OR-of-AND scope options, resource-specific provider
        definitions, and each action's complete AND requirements. Actions that
        need several groups appear in every required group. Empty-requirement
        actions have no selectable group and remain in get_action_availability.
        Returns an empty tuple for legacy configurations. This is metadata,
        not authorization; the platform must validate and store selections.
        """
        config = self.config.permissions
        if config is None:
            return ()
        return tuple(
            PermissionGroupActions(
                group.id, group.display_name, group.description, group.scope_options,
                tuple(scope for key, scope in config.scopes.items()
                      if any(key in option for option in group.scope_options)),
                tuple(PermissionAction(name, action.display_name or name, action.description,
                                       tuple(action.required_permission_groups))
                      for name, action in self.config.actions.items()
                      if action.required_permission_groups and group.id in action.required_permission_groups),
            )
            for group in config.groups.values()
        )

    def _validate_auth(self, context: ExecutionContext) -> None:
        """Validate the auth envelope's credentials against ``auth.fields``.

        The platform always passes ``context.auth`` as the
        wrapped envelope ``{"auth_type": ..., "credentials": {...}}``.  The
        ``auth.fields`` schema in ``config.json`` describes only the inner
        ``credentials`` object, so validation runs against
        ``context.auth["credentials"]`` — not the whole envelope.

        Integrations with no auth or no ``fields`` key skip validation entirely.

        Raises:
            ValidationError: (source ``"auth"``) if ``context.auth`` is not a
                wrapped envelope (a dict with a non-empty string ``auth_type``
                and a dict ``credentials``), or if the credentials fail the
                schema.
        """
        if "fields" not in self.config.auth:
            return

        auth = context.auth
        has_valid_credentials = isinstance(auth, dict) and isinstance(auth.get("credentials"), dict)
        has_valid_auth_type = (
            isinstance(auth, dict)
            and isinstance(auth.get("auth_type"), str)
            and auth.get("auth_type") != ""
        )
        if not has_valid_credentials or not has_valid_auth_type:
            raise ValidationError(
                'context.auth must be the platform auth envelope '
                '{"auth_type": ..., "credentials": {...}} with a non-empty '
                'auth_type; flat auth is not supported.',
                source="auth",
            )

        valid_auth_types = {member.value for member in AuthType}
        if auth["auth_type"] not in valid_auth_types:
            raise ValidationError(
                f'Unknown auth_type "{auth["auth_type"]}" in context.auth; '
                f'expected one of: {", ".join(sorted(valid_auth_types))}.',
                source="auth",
            )

        auth_config = self.config.auth["fields"]
        validator = Draft7Validator(auth_config)
        errors = sorted(validator.iter_errors(context.auth["credentials"]), key=lambda e: e.path)
        if errors:
            message = ""
            for error in errors:
                message += f"{list(error.schema_path)}, {error.message},\n "
            raise ValidationError(message, auth_config, context.auth["credentials"], source="auth")

    async def execute_action(self,
                           name: str,
                           inputs: Dict[str, Any],
                           context: ExecutionContext) -> IntegrationResult:
        """Execute a registered action.

        Args:
            name: Name of the action to execute
            inputs: Action inputs
            context: Execution context

        Returns:
            IntegrationResult with action data (ResultType.ACTION),
            action error (ResultType.ACTION_ERROR) if the handler returned ActionError,
            or validation error (ResultType.VALIDATION_ERROR) if schema validation fails.
            Permission denials use PermissionActionError with code permission_denied
            and safe structured details. Denied handlers are never constructed.
        """
        try:
            if name not in self._action_handlers:
                raise ValidationError(f"Action '{name}' not registered")

            # Validate inputs against action schema
            action_config = self.config.actions[name]
            self._require_permissions(context, action_config.required_permission_groups)
            validator = _schema_validator(action_config.input_schema)
            errors = sorted(validator.iter_errors(inputs), key=lambda e: e.path)
            if errors:
                message = ""
                for error in errors:
                    message += f"{list(error.schema_path)}, {error.message},\n "
                raise ValidationError(message, action_config.input_schema, inputs, source="input")

            self._validate_auth(context)

            # Each input declared with the file schema becomes a File
            try:
                inputs = convert_file_inputs(action_config.input_schema, inputs, context)
            except FileTransferError as e:
                raise ValidationError(str(e), action_config.input_schema, source="input")

            # Create handler instance and execute
            handler = self._action_handlers[name]()
            previous_identity = (context._integration_name, context._integration_version)
            context._set_integration_identity(self.config.name, self.config.version)
            result = None
            try:
                result = await handler.execute(inputs, context)

                # Each File in the result becomes its wire form. A large file is uploaded here.
                if isinstance(result, ActionResult):
                    result.data = await convert_file_outputs(result.data, context)
            except FileTransferError as e:
                # A file the SDK could not download or upload is an action failure, not a crash.
                # The handler has run by then, so a cost that it reported is kept.
                cost_usd = result.cost_usd if isinstance(result, ActionResult) else None
                result = ActionError(message=str(e), cost_usd=cost_usd)
            finally:
                context._set_integration_identity(*previous_identity)

            # Handle ActionError - skip output schema validation
            if isinstance(result, ActionError):
                return IntegrationResult(
                    version=__version__,
                    type=ResultType.ACTION_ERROR,
                    result=result
                )

            # Validate that result is ActionResult
            if not isinstance(result, ActionResult):
                raise ValidationError(
                    f"Action handler '{name}' must return ActionResult or ActionError, got {type(result).__name__}",
                    source="output"
                )

            # Validate output schema against the data inside ActionResult
            validator = _schema_validator(action_config.output_schema)
            errors = sorted(validator.iter_errors(result.data), key=lambda e: e.path)
            if errors:
                message = ""
                for error in errors:
                    message += f"{list(error.schema_path)}, {error.message},\n "
                raise ValidationError(message, action_config.output_schema, result.data, source="output")

            # Return IntegrationResult with ActionResult directly
            return IntegrationResult(
                version=__version__,
                type=ResultType.ACTION,
                result=result
            )
        except PermissionDeniedError as e:
            return IntegrationResult(
                version=__version__, type=ResultType.ACTION_ERROR,
                result=PermissionActionError(message=str(e), details=e.to_dict()),
            )
        except ValidationError as e:
            return IntegrationResult(
                version=__version__,
                type=ResultType.VALIDATION_ERROR,
                result={
                    'message': str(e),
                    'property': None,
                    'value': None,
                    'source': getattr(e, 'source', 'legacy')
                }
            )

    async def execute_polling_trigger(self,
                                    name: str,
                                    inputs: Dict[str, Any],
                                    last_poll_ts: Optional[str],
                                    context: ExecutionContext) -> List[Dict[str, Any]]:
        """Execute a registered polling trigger
        
        Args:
            name: Name of the polling trigger to execute
            inputs: Trigger inputs
            last_poll_ts: Last poll timestamp
            context: Execution context
            
        Returns:
            List of records
            
        Raises:
            PermissionDeniedError: If workspace or provider access is missing.
            ValidationError: If inputs or outputs don't match schema
        """
        if name not in self._polling_handlers:
            raise ValidationError(f"Polling trigger '{name}' not registered")

        # Validate trigger configuration
        trigger_config = self.config.polling_triggers[name]
        self._require_permissions(context, trigger_config.required_permission_groups)
        try:
            validate(inputs, trigger_config.input_schema)
        except Exception as e:
            raise ValidationError(e.message, e.schema, e.instance)

        self._validate_auth(context)

        # Create handler instance and execute
        handler = self._polling_handlers[name]()
        previous_identity = (context._integration_name, context._integration_version)
        context._set_integration_identity(self.config.name, self.config.version)
        try:
            records = await handler.poll(inputs, last_poll_ts, context)
        finally:
            context._set_integration_identity(*previous_identity)
        # Validate each record
        for record in records:
            if "id" not in record:
                raise ValidationError(
                    f"Polling trigger '{name}' returned record without required 'id' field")
            if "data" not in record:
                raise ValidationError(
                    f"Polling trigger '{name}' returned record without required 'data' field")

            # Validate record data against output schema
            try:
                validate(record["data"], trigger_config.output_schema)
            except Exception as e:
                raise ValidationError(e.message, e.schema, e.instance)
            
        return records

    async def get_connected_account(self, context: ExecutionContext) -> IntegrationResult:
        """Get connected account information

        Args:
            context: Execution context

        Returns:
            IntegrationResult containing connected account data

        Raises:
            PermissionDeniedError: If workspace or provider access is missing.
            ValidationError: If no connected account handler is registered or auth is invalid
        """
        if not self._connected_account_handler:
            raise ValidationError("No connected account handler registered")

        requirements = self.config.permissions.connected_account_required_groups if self.config.permissions else None
        self._require_permissions(context, requirements)
        self._validate_auth(context)

        handler = self._connected_account_handler()
        previous_identity = (context._integration_name, context._integration_version)
        context._set_integration_identity(self.config.name, self.config.version)
        try:
            account_info = await handler.get_account_info(context)
        finally:
            context._set_integration_identity(*previous_identity)

        if not isinstance(account_info, ConnectedAccountInfo):
            raise ValidationError(
                f"Connected account handler must return ConnectedAccountInfo, got {type(account_info).__name__}"
            )

        # Return IntegrationResult with ConnectedAccountInfo object directly
        return IntegrationResult(
            version=__version__,
            type=ResultType.CONNECTED_ACCOUNT,
            result=account_info
        )

