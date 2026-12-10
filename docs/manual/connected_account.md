# Connected Account Information

> This guide covers connected account display for integrations. For a complete walkthrough of building an integration, see [Building Your First Integration](building_your_first_integration.md).

## Overview

Integrations can provide connected account information to display which account was used to authorize the integration. This improves transparency and helps users understand which credentials are being used.

When enabled, the platform will:
- Automatically fetch account information when a user authorizes the integration
- Cache the information in the database for fast display
- Show "Connected to **email@example.com** for everyone in **workspace/plan name**" in the UI

## Configuration

To enable connected account support, add the `supports_connected_account` field to your integration's `config.json`:

```json
{
  "name": "github",
  "version": "1.0.0",
  "entry_point": "main.py",
  "description": "GitHub integration for repository management",
  "supports_connected_account": true,
  "auth": {
    "type": "platform",
    "provider": "Github"
  },
  "actions": {
    "create_issue": {
      "display_name": "Create Issue",
      "description": "Creates a new issue in a repository",
      "input_schema": {
        "type": "object",
        "properties": {
          "repo": { "type": "string", "description": "Repository name (owner/repo)" },
          "title": { "type": "string", "description": "Issue title" }
        },
        "required": ["repo", "title"]
      },
      "output_schema": {
        "type": "object",
        "properties": {
          "issue_url": { "type": "string", "description": "URL of the created issue" }
        }
      }
    }
  }
}
```

### Field Details

- **Field**: `supports_connected_account`
- **Type**: `boolean`
- **Required**: No (defaults to `false`)
- **Description**: When `true`, the integration must register a `ConnectedAccountHandler` using the `@integration.connected_account()` decorator

## Implementation

### The ConnectedAccountInfo Model

The SDK provides a `ConnectedAccountInfo` dataclass for returning user information:

```python
from autohive_integrations_sdk import ConnectedAccountInfo

account_info = ConnectedAccountInfo(
    email="person@example.com",
    username="example-user",
    user_id="user-7",
)
```

The fields `email`, `first_name`, `last_name`, `username`, `user_id`, `avatar_url`, and `organization` are optional strings that default to `None`. Import the SDK's model; do not redeclare it in your integration.

### Implementing Connected Account Handler

Register a connected account handler using the `@integration.connected_account()` decorator:

```python
from pathlib import Path

from autohive_integrations_sdk import Integration, ConnectedAccountHandler, ConnectedAccountInfo, ExecutionContext

integration = Integration.load(Path(__file__).with_name("config.json"))

@integration.connected_account()
class MyConnectedAccountHandler(ConnectedAccountHandler):
    async def get_account_info(self, context: ExecutionContext) -> ConnectedAccountInfo:
        """
        Returns information about the connected account.

        This method is called once when a user authorizes the integration.
        The returned information is cached in the database.

        Args:
            context: ExecutionContext containing auth credentials and metadata

        Returns:
            ConnectedAccountInfo with user information
        """
        # Fetch user info from the API
        # For platform OAuth, context.fetch() auto-injects the Authorization header.
        # For custom auth, pass headers manually using context.auth["credentials"].get("api_key")
        response = await context.fetch(
            "https://api.example.com/user",
            method="GET"
        )

        # Return ConnectedAccountInfo with available fields
        user_data = response.data
        name = user_data.get("name", "")
        name_parts = name.split(maxsplit=1) if name else []

        return ConnectedAccountInfo(
            email=user_data.get("email"),
            username=user_data.get("login"),
            first_name=name_parts[0] if len(name_parts) > 0 else None,
            last_name=name_parts[1] if len(name_parts) > 1 else None,
            avatar_url=user_data.get("avatar_url"),
            organization=user_data.get("company"),
            user_id=str(user_data.get("id"))
        )
```

## Example: GitHub Integration

Here's a complete example for a GitHub integration:

```python
from pathlib import Path

from autohive_integrations_sdk import Integration, ConnectedAccountHandler, ConnectedAccountInfo, ExecutionContext

integration = Integration.load(Path(__file__).with_name("config.json"))

@integration.connected_account()
class GithubConnectedAccountHandler(ConnectedAccountHandler):
    async def get_account_info(self, context: ExecutionContext) -> ConnectedAccountInfo:
        """Fetch GitHub user information"""
        # context.fetch() auto-injects the Authorization header for platform OAuth
        response = await context.fetch(
            "https://api.github.com/user",
            method="GET",
            headers={"Accept": "application/vnd.github.v3+json"}
        )

        # Parse name into first/last
        user_data = response.data
        name = user_data.get("name", "")
        name_parts = name.split(maxsplit=1) if name else []

        return ConnectedAccountInfo(
            email=user_data.get("email"),
            username=user_data.get("login"),
            first_name=name_parts[0] if len(name_parts) > 0 else None,
            last_name=name_parts[1] if len(name_parts) > 1 else None,
            avatar_url=user_data.get("avatar_url"),
            organization=user_data.get("company"),
            user_id=str(user_data.get("id"))
        )
```

## Example: LinkedIn Integration

For OAuth integrations with different API structures:

```python
from pathlib import Path

from autohive_integrations_sdk import Integration, ConnectedAccountHandler, ConnectedAccountInfo, ExecutionContext

integration = Integration.load(Path(__file__).with_name("config.json"))

@integration.connected_account()
class LinkedInConnectedAccountHandler(ConnectedAccountHandler):
    async def get_account_info(self, context: ExecutionContext) -> ConnectedAccountInfo:
        """Fetch LinkedIn user information"""
        # context.fetch() auto-injects the Authorization header for platform OAuth
        response = await context.fetch(
            "https://api.linkedin.com/v2/userinfo",
            method="GET"
        )

        user_data = response.data
        return ConnectedAccountInfo(
            email=user_data.get("email"),
            first_name=user_data.get("given_name"),
            last_name=user_data.get("family_name"),
            avatar_url=user_data.get("picture"),
            user_id=user_data.get("sub")
        )
```

## Display Priority

The platform displays the connected account information with the following priority:

1. **Email** - If available, email is shown
2. **Username** - If no email, username is shown
3. **First Name** - If neither email nor username, first name is shown

Example displays:
- `Connected to john.doe@company.com for everyone in Engineering workspace`
- `Connected to johndoe for everyone in My Company plan`
- `Connected to John for everyone in Operations workspace`

## Best Practices

1. **Fill as many fields as possible** - The more information you provide, the better the user experience
2. **Handle API errors gracefully** - If the API call fails, raise an exception with a clear message
3. **Don't expose sensitive data** - Only return public profile information
4. **Use the user_id field** - Include a unique identifier when available for future features
5. **Test thoroughly** - Verify your implementation returns correct data for different account types

## When is it Called?

The connected account handler's `get_account_info()` method is invoked automatically:

1. **After OAuth authorization** - When a user completes the OAuth flow
2. **After custom auth setup** - When custom authentication credentials are saved

The information is cached in the database and not fetched on every page load, ensuring fast UI performance.

## Error Handling

`Integration.get_connected_account(context)` requires a registered handler and valid configured auth. The handler must return the SDK's `ConnectedAccountInfo`, which is wrapped in an `IntegrationResult` with `type == ResultType.CONNECTED_ACCOUNT`.

Missing registration, invalid auth, or a return value such as `None` raises `ValidationError`. Exceptions raised by the handler propagate; unlike `execute_action`, this method does not turn validation failures into `VALIDATION_ERROR` results. Platform logging, caching, and fallback behavior belong to the host application, not the SDK contract.

## Troubleshooting

### Connected account not showing

1. Verify `supports_connected_account: true` is in config.json
2. Check that a `ConnectedAccountHandler` is registered with `@integration.connected_account()`
3. Look for errors in logs during authorization
4. Ensure the API endpoint returns valid data
5. Re-upload the integration after making changes

### API authentication fails

1. Verify the access token is valid in context.auth
2. Check API endpoint URLs and authentication headers
3. Ensure the OAuth scopes include permission to fetch user info
4. Test the API call independently to verify it works

## Migration Notes

Existing integrations without this feature continue working without changes. Setting `supports_connected_account: false` (or omitting the field) means the system won't attempt to fetch account information.

## Versioned permission contract

When `permissions.version: 1` is enabled, registration requires
`permissions.connected_account.required_permission_groups`. Use an explicit
empty list when identity claims suffice. Account lookup requires a typed runtime
policy and applies the shared permission evaluator before handler construction.
It raises `PermissionDeniedError` if access is missing. Optional enrichment must
not require every workspace to select extra data permissions. See
[Permission groups](permissions.md) for configuration and platform requirements.
