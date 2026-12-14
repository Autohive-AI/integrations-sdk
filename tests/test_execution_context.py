"""Tests for ExecutionContext — HTTP fetching, auth injection, retries."""

import asyncio
from urllib.parse import parse_qs, urlsplit
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aioresponses import aioresponses
from yarl import URL

from autohive_integrations_sdk import (
    __version__,
    ExecutionContext,
    HTTPError,
    RateLimitError,
)


BASE_URL = "https://api.example.com/resource"


@pytest.fixture
def mock_aio():
    with aioresponses() as m:
        yield m


# ── Basic HTTP ───────────────────────────────────────────────────────────────


async def test_fetch_get_json(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL)

    assert data.data == {"ok": True}
    assert data.status == 200
    assert "Content-Type" in data.headers


async def test_fetch_post_json(mock_aio):
    mock_aio.post(BASE_URL, payload={"id": 1})

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL, method="POST", json={"name": "test"})

    assert data.data == {"id": 1}


async def test_fetch_text_response(mock_aio):
    mock_aio.get(BASE_URL, body="plain text", content_type="text/plain")

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL)

    assert data.data == "plain text"


async def test_fetch_empty_response_204(mock_aio):
    mock_aio.get(BASE_URL, body="", status=204, content_type="text/plain")

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL)

    assert data.data is None
    assert data.status == 204


# ── Error handling ───────────────────────────────────────────────────────────


async def test_fetch_rate_limit(mock_aio):
    mock_aio.get(
        BASE_URL,
        status=429,
        body="rate limited",
        headers={"Retry-After": "120"},
        content_type="text/plain",
    )

    async with ExecutionContext() as ctx:
        with pytest.raises(RateLimitError) as exc_info:
            await ctx.fetch(BASE_URL)

    assert exc_info.value.retry_after == 120
    assert exc_info.value.status == 429


async def test_fetch_http_error(mock_aio):
    mock_aio.get(BASE_URL, status=500, body="server error", content_type="text/plain")

    async with ExecutionContext() as ctx:
        with pytest.raises(HTTPError) as exc_info:
            await ctx.fetch(BASE_URL)

    assert exc_info.value.status == 500


async def test_fetch_http_error_preserves_headers(mock_aio):
    mock_aio.put(
        BASE_URL,
        status=409,
        payload={"message": "duplicate email"},
        headers={"X-Allow-Duplicates": "override-code-7f3a"},
    )

    async with ExecutionContext() as ctx:
        with pytest.raises(HTTPError) as exc_info:
            await ctx.fetch(BASE_URL, method="PUT")

    err = exc_info.value
    assert err.status == 409
    assert err.response_data == {"message": "duplicate email"}
    assert err.headers["X-Allow-Duplicates"] == "override-code-7f3a"


async def test_fetch_http_error_headers_not_in_message(mock_aio):
    """Headers must never leak into str(exc), which the platform serializes."""
    secret = "distinctive-header-value-91c2"
    mock_aio.get(
        BASE_URL,
        status=400,
        body="bad request",
        headers={"X-Debug-Token": secret},
        content_type="text/plain",
    )

    async with ExecutionContext() as ctx:
        with pytest.raises(HTTPError) as exc_info:
            await ctx.fetch(BASE_URL)

    err = exc_info.value
    assert err.headers["X-Debug-Token"] == secret
    assert str(err) == "HTTP 400: Request failed"
    assert secret not in str(err)
    assert secret not in repr(err)
    assert secret not in err.message


@pytest.mark.parametrize("status", [400, 429, 503])
@pytest.mark.parametrize("content_type,body", [
    ("application/json", '{"error":"PRIVATE_BODY_SENTINEL"}'),
    ("text/plain", "PRIVATE_BODY_SENTINEL"),
    ("application/json", "PRIVATE_BODY_SENTINEL malformed-json"),
])
async def test_fetch_error_diagnostics_do_not_expose_provider_data(mock_aio, capsys, caplog, status, content_type, body):
    sentinel = "PRIVATE_BODY_SENTINEL"
    private_url = f"{BASE_URL}/{sentinel}?credential={sentinel}"
    mock_aio.get(private_url, status=status, body=body, content_type=content_type,
                 headers={"Retry-After": "2", "X-Private-Header": sentinel})
    async with ExecutionContext() as ctx:
        with pytest.raises(HTTPError) as exc_info:
            await ctx.fetch(private_url)
    err = exc_info.value
    assert sentinel in str(err.response_data)
    assert err.headers["X-Private-Header"] == sentinel
    assert sentinel not in str(err)
    assert sentinel not in repr(err)
    assert sentinel not in err.message
    captured = capsys.readouterr()
    assert sentinel not in captured.out + captured.err + caplog.text
    assert "method=GET" in caplog.text
    assert f"status={status}" in caplog.text
    assert "request_id=" in caplog.text


@pytest.mark.parametrize("error", [aiohttp.ClientError("PRIVATE_EXCEPTION_SENTINEL"), asyncio.TimeoutError(),
                                    RuntimeError("PRIVATE_EXCEPTION_SENTINEL")])
async def test_fetch_exception_logs_do_not_include_error_or_url(mock_aio, capsys, caplog, error):
    sentinel = "PRIVATE_EXCEPTION_SENTINEL"
    private_url = f"{BASE_URL}/{sentinel}?token={sentinel}"
    mock_aio.get(private_url, exception=error)
    async with ExecutionContext(request_config={"max_retries": 0, "timeout": 1}) as ctx:
        with pytest.raises(type(error)):
            await ctx.fetch(private_url)
    captured = capsys.readouterr()
    assert sentinel not in captured.out + captured.err + caplog.text


async def test_fetch_sdk_retry_preserves_query_and_body_without_logging_exception(mock_aio, capsys, caplog):
    sentinel = "PRIVATE_RETRY_SENTINEL"
    url = f"{BASE_URL}?existing=1"
    params = {"$filter": "name eq 'A''+B'"}
    encoded_url = str(URL(url).with_query({"existing": "1", **params}))
    mock_aio.post(encoded_url, exception=aiohttp.ClientConnectionError(sentinel))
    mock_aio.post(encoded_url, payload={"ok": True})
    async with ExecutionContext(request_config={"max_retries": 1, "timeout": 1}) as ctx:
        with patch("asyncio.sleep") as sleep:
            result = await ctx.fetch(url, method="POST", params=params, data={"value": sentinel},
                                     content_type="application/json")
    assert result.data == {"ok": True}
    sleep.assert_awaited_once_with(1)
    assert len(mock_aio.requests) == 1
    key, calls = next(iter(mock_aio.requests.items()))
    assert len(calls) == 2
    assert calls[0].kwargs["data"] == calls[1].kwargs["data"]
    assert parse_qs(urlsplit(str(key[1])).query)["$filter"] == ["name eq 'A''+B'"]
    captured = capsys.readouterr()
    assert sentinel not in captured.out + captured.err + caplog.text


async def test_session_creation_fails_closed_without_replay_control():
    session = MagicMock(spec=["close"])
    session.close = AsyncMock()
    with patch("autohive_integrations_sdk.integration.aiohttp.ClientSession", return_value=session):
        context = ExecutionContext()
        from autohive_integrations_sdk.integration import ConfigurationError
        with pytest.raises(ConfigurationError, match="automatic replay cannot be disabled"):
            await context.__aenter__()
    session.close.assert_awaited_once()
    assert context._session is None


async def test_fetch_rate_limit_preserves_headers(mock_aio):
    mock_aio.get(
        BASE_URL,
        status=429,
        body="rate limited",
        headers={"Retry-After": "15", "X-RateLimit-Reset": "1700000000"},
        content_type="text/plain",
    )

    async with ExecutionContext() as ctx:
        with pytest.raises(RateLimitError) as exc_info:
            await ctx.fetch(BASE_URL)

    err = exc_info.value
    assert err.retry_after == 15
    assert err.response_data == "rate limited"
    assert err.headers["Retry-After"] == "15"
    assert err.headers["X-RateLimit-Reset"] == "1700000000"
    assert str(err) == "HTTP 429: Rate limit exceeded"


@pytest.mark.parametrize("header", ["PRIVATE_RETRY_HEADER_SENTINEL", "-1", "999999999999999999999999", "NaN",
                                    "Wed, 21 Oct 2026 07:28:00 GMT"])
async def test_fetch_malformed_retry_after_is_safe(mock_aio, capsys, caplog, header):
    mock_aio.get(BASE_URL, status=429, body="PRIVATE_BODY_SENTINEL", headers={"Retry-After": header})
    async with ExecutionContext() as ctx:
        with pytest.raises(RateLimitError) as exc_info:
            await ctx.fetch(BASE_URL)
    assert exc_info.value.retry_after == 60
    assert exc_info.value.headers["Retry-After"] == header
    assert "PRIVATE" not in str(exc_info.value)
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err + caplog.text


@pytest.mark.parametrize("header,expected", [("0", 0), ("86400", 86400), ("86401", 60), ("2147483647", 60)])
async def test_fetch_retry_after_has_operational_bound(mock_aio, capsys, caplog, header, expected):
    mock_aio.get(
        BASE_URL, status=429, body="PRIVATE_RATE_LIMIT_BODY",
        headers={"Retry-After": header, "X-Private-Header": "PRIVATE_RATE_LIMIT_HEADER"},
    )
    async with ExecutionContext() as ctx:
        with pytest.raises(RateLimitError) as exc_info:
            await ctx.fetch(BASE_URL)
    error = exc_info.value
    assert error.retry_after == expected
    assert error.headers["Retry-After"] == header
    assert error.headers["X-Private-Header"] == "PRIVATE_RATE_LIMIT_HEADER"
    assert error.response_data == "PRIVATE_RATE_LIMIT_BODY"
    assert "PRIVATE" not in str(error)
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err + caplog.text


# ── Auth injection ───────────────────────────────────────────────────────────


async def test_fetch_oauth_bearer_token(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    auth = {
        "auth_type": "PlatformOauth2",
        "credentials": {"access_token": "tok_abc"},
    }
    async with ExecutionContext(auth=auth) as ctx:
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["Authorization"] == "Bearer tok_abc"


async def test_fetch_no_auth_injection_when_header_provided(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    auth = {
        "auth_type": "PlatformOauth2",
        "credentials": {"access_token": "tok_abc"},
    }
    async with ExecutionContext(auth=auth) as ctx:
        await ctx.fetch(BASE_URL, headers={"Authorization": "Custom xyz"})

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["Authorization"] == "Custom xyz"


# ── User-Agent ──────────────────────────────────────────────────────────────


async def test_fetch_sets_default_user_agent(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["User-Agent"] == f"AutohiveIntegrationsSDK/{__version__}"


async def test_fetch_default_user_agent_includes_integration_identity(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        ctx._set_integration_identity("My Integration", "1.0.0 beta")
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert (
        request.kwargs["headers"]["User-Agent"]
        == f"AutohiveIntegrationsSDK/{__version__} My-Integration/1.0.0-beta"
    )


async def test_fetch_user_agent_header_can_be_overridden(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(BASE_URL, headers={"User-Agent": "CustomIntegration/1.0"})

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["User-Agent"] == "CustomIntegration/1.0"


async def test_fetch_user_agent_argument_sets_user_agent(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(BASE_URL, user_agent="CustomIntegration/1.0")

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["User-Agent"] == "CustomIntegration/1.0"


async def test_fetch_user_agent_header_takes_precedence_over_argument(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(
            BASE_URL,
            headers={"User-Agent": "HeaderIntegration/1.0"},
            user_agent="ArgumentIntegration/1.0",
        )

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert request.kwargs["headers"]["User-Agent"] == "HeaderIntegration/1.0"


async def test_fetch_lowercase_user_agent_header_can_be_overridden(mock_aio):
    mock_aio.get(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(BASE_URL, headers={"user-agent": "CustomIntegration/1.0"})

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert "User-Agent" not in request.kwargs["headers"]
    assert request.kwargs["headers"]["user-agent"] == "CustomIntegration/1.0"


# ── Query params ─────────────────────────────────────────────────────────────


async def test_fetch_query_params(mock_aio):
    # The SDK appends params to the URL string before making the request,
    # so we need to register the mock with a pattern or the full URL.
    url_with_params = f"{BASE_URL}?page=1&limit=10"
    mock_aio.get(url_with_params, payload={"ok": True})

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL, params={"page": 1, "limit": 10})

    assert data.data == {"ok": True}


# ── Retry logic ──────────────────────────────────────────────────────────────


async def test_fetch_retry_on_client_error(mock_aio):
    mock_aio.get(BASE_URL, exception=aiohttp.ClientError("connection reset"))
    mock_aio.get(BASE_URL, payload={"ok": True})

    cfg = {"max_retries": 1, "timeout": 1}
    async with ExecutionContext(request_config=cfg) as ctx:
        with patch("asyncio.sleep", return_value=None) as mock_sleep:
            data = await ctx.fetch(BASE_URL)

    assert data.data == {"ok": True}
    mock_sleep.assert_awaited_once()


# ── Context manager ──────────────────────────────────────────────────────────


async def test_context_manager():
    ctx = ExecutionContext()
    assert ctx._session is None

    async with ctx:
        assert ctx._session is not None
        assert not ctx._session.closed

    assert ctx._session is None


# ── Form-encoded body ────────────────────────────────────────────────────────


async def test_fetch_form_encoded_body(mock_aio):
    mock_aio.post(BASE_URL, payload={"ok": True})

    async with ExecutionContext() as ctx:
        await ctx.fetch(
            BASE_URL,
            method="POST",
            data={"username": "alice", "password": "secret"},
            content_type="application/x-www-form-urlencoded",
        )

    key = ("POST", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    body = request.kwargs["data"]
    # urlencode produces "username=alice&password=secret" (order may vary)
    assert "username=alice" in body
    assert "password=secret" in body


# ── Nested params ────────────────────────────────────────────────────────────


async def test_fetch_nested_params(mock_aio):
    """Dicts/lists in params are JSON-serialized."""
    import json as _json

    expected_url = f"{BASE_URL}?filter=%7B%22status%22%3A+%22active%22%7D"
    mock_aio.get(expected_url, payload={"ok": True})

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL, params={"filter": {"status": "active"}})

    assert data.data == {"ok": True}


# ── URL with existing query string ──────────────────────────────────────────


async def test_fetch_params_appended_with_ampersand(mock_aio):
    """When URL already has '?', params are joined with '&'."""
    base_with_query = f"{BASE_URL}?existing=1"
    full_url = f"{base_with_query}&page=2"
    mock_aio.get(full_url, payload={"ok": True})

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(base_with_query, params={"page": 2})

    assert data.data == {"ok": True}


# ── Timeout triggers retry ──────────────────────────────────────────────────


async def test_fetch_retry_on_timeout(mock_aio):
    """asyncio.TimeoutError triggers a retry just like ClientError."""
    import asyncio

    mock_aio.get(BASE_URL, exception=asyncio.TimeoutError())
    mock_aio.get(BASE_URL, payload={"ok": True})

    cfg = {"max_retries": 1, "timeout": 1}
    async with ExecutionContext(request_config=cfg) as ctx:
        with patch("asyncio.sleep", return_value=None):
            data = await ctx.fetch(BASE_URL)

    assert data.data == {"ok": True}


# ── Max retries exhausted ───────────────────────────────────────────────────


async def test_fetch_max_retries_exhausted(mock_aio):
    """After all retries fail, the error propagates."""
    mock_aio.get(BASE_URL, exception=aiohttp.ClientError("fail"))
    mock_aio.get(BASE_URL, exception=aiohttp.ClientError("fail again"))

    cfg = {"max_retries": 1, "timeout": 1}
    async with ExecutionContext(request_config=cfg) as ctx:
        with patch("asyncio.sleep", return_value=None):
            with pytest.raises(aiohttp.ClientError):
                await ctx.fetch(BASE_URL)


# ── Non-OAuth auth types ────────────────────────────────────────────────────


async def test_fetch_no_bearer_for_apikey_auth(mock_aio):
    """ApiKey auth type should not auto-inject a Bearer token."""
    mock_aio.get(BASE_URL, payload={"ok": True})

    auth = {"auth_type": "ApiKey", "credentials": {"access_token": "tok_abc"}}
    async with ExecutionContext(auth=auth) as ctx:
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert "Authorization" not in request.kwargs["headers"]


async def test_fetch_no_bearer_for_custom_auth(mock_aio):
    """Custom auth type should not auto-inject a Bearer token."""
    mock_aio.get(BASE_URL, payload={"ok": True})

    auth = {"auth_type": "Custom", "credentials": {"api_key": "xyz"}}
    async with ExecutionContext(auth=auth) as ctx:
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert "Authorization" not in request.kwargs["headers"]


async def test_fetch_no_bearer_for_basic_auth(mock_aio):
    """Basic auth type should not auto-inject a Bearer token."""
    mock_aio.get(BASE_URL, payload={"ok": True})

    auth = {"auth_type": "Basic", "credentials": {"username": "u", "password": "p"}}
    async with ExecutionContext(auth=auth) as ctx:
        await ctx.fetch(BASE_URL)

    key = ("GET", URL(BASE_URL))
    request = mock_aio.requests[key][0]
    assert "Authorization" not in request.kwargs["headers"]


# ── Session auto-created ────────────────────────────────────────────────────


async def test_fetch_creates_session_without_context_manager(mock_aio):
    """fetch() creates a session if called without 'async with'."""
    mock_aio.get(BASE_URL, payload={"ok": True})

    ctx = ExecutionContext()
    assert ctx._session is None

    data = await ctx.fetch(BASE_URL)
    assert data.data == {"ok": True}
    assert ctx._session is not None

    # Clean up
    await ctx._session.close()


# ── JSON error response ─────────────────────────────────────────────────────


async def test_fetch_http_error_json_body(mock_aio):
    """Non-2xx with JSON body stores parsed dict in response_data."""
    mock_aio.get(
        BASE_URL,
        status=400,
        payload={"error": "bad request", "code": "INVALID"},
    )

    async with ExecutionContext() as ctx:
        with pytest.raises(HTTPError) as exc_info:
            await ctx.fetch(BASE_URL)

    assert exc_info.value.status == 400
    assert exc_info.value.response_data == {"error": "bad request", "code": "INVALID"}


# ── Response parse fallback ─────────────────────────────────────────────────


async def test_fetch_json_parse_failure_falls_back_to_text(mock_aio):
    """When Content-Type says JSON but body isn't valid JSON, falls back to text."""
    mock_aio.get(
        BASE_URL,
        status=200,
        body="not valid json",
        content_type="application/json",
    )

    async with ExecutionContext() as ctx:
        data = await ctx.fetch(BASE_URL)

    assert data.data == "not valid json"
