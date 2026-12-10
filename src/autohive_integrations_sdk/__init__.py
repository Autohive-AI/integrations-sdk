# Version
__version__ = "3.0.0.dev0"

# Re-export classes from integration module
from autohive_integrations_sdk.integration import (
    Integration, ExecutionContext, ActionHandler, PollingTriggerHandler, ConnectedAccountHandler,
    ConnectedAccountInfo, ValidationError, HTTPError, RateLimitError,
    ActionResult, ActionError, IntegrationResult, ResultType, FetchResponse
)
from autohive_integrations_sdk.files import File, FILE_SCHEMA_ID

# Public provider-neutral permission contract.
from autohive_integrations_sdk.permissions import (
    PermissionContext, PermissionScope, PermissionGroup, PermissionConfig,
    PermissionDeniedError, PermissionAvailability, PermissionAction,
    PermissionGroupActions, evaluate_permissions,
)
from autohive_integrations_sdk.integration import PermissionActionError, ConfigurationError
