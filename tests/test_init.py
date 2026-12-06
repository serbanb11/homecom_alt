"""Tests for HomeComAlt module."""
# pylint: disable=protected-access

import asyncio
import time
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlencode

import jwt
import pytest
from aiohttp import (
    ClientConnectorError,
    ClientResponseError,
    ClientSession,
    ContentTypeError,
)

from homecom_alt import (
    ApiError,
    AuthFailedError,
    ConnectionOptions,
    HomeComAlt,
    HomeComCommodule,
    HomeComGeneric,
    HomeComIcom,
    HomeComK40,
    HomeComRac,
    HomeComRrc2,
    HomeComWddw2,
    NotRespondingError,
)
from homecom_alt.const import (
    BOSCHCOM_DOMAIN,
    BOSCHCOM_ENDPOINT_BULK,
    BULK_TIMEOUT,
    DEFAULT_TIMEOUT,
    JSON,
    MAX_BULK_ENDPOINTS,
    OAUTH_DOMAIN,
    OAUTH_ENDPOINT,
    OAUTH_PARAMS,
    OAUTH_PARAMS_BUDERUS,
    TOKEN_TIMEOUT,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def create_test_jwt(expiration: int = 9999999999) -> str:
    """Create a valid JWT token for testing."""
    secret = "test_secret_key"
    payload = {
        "sub": "1234567890",
        "name": "Test User",
        "exp": expiration,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


DEVICE_ID = "test-device-123"


def _make_options(**overrides):  # noqa: ANN003, ANN202
    defaults = {
        "username": "test_user",
        "token": create_test_jwt(),
        "refresh_token": "test_refresh",
        "code": "test_code",
    }
    defaults.update(overrides)
    return ConnectionOptions(**defaults)


def _mock_json_response(data, status=HTTPStatus.OK):  # noqa: ANN001, ANN202
    """Return an AsyncMock that behaves like an aiohttp response."""
    resp = AsyncMock()
    resp.status = status
    resp.json = AsyncMock(return_value=data)
    return resp


def _build_bulk_response(resource_paths, path_resolver):  # noqa: ANN001, ANN202
    """Build a mock bulk API response from a list of resource paths.

    path_resolver is a callable that takes a resource path string and returns
    the payload for that path.
    """
    response_paths = []
    for path in resource_paths:
        payload = path_resolver(path)
        response_paths.append(
            {
                "resourcePath": path,
                "serverStatus": 200,
                "gatewayResponse": {"status": 200, "payload": payload},
            }
        )
    return [{"gatewayId": DEVICE_ID, "resourcePaths": response_paths}]


def _k40_bulk_route(url, args, kwargs, overrides=None):  # noqa: ANN001, ANN202, ARG001
    """Handle a K40 bulk request in a mock route function.

    *overrides* is an optional dict mapping path substrings to payloads.
    """
    posted_data = args[0] if args else kwargs.get("data", [{}])
    resource_paths = posted_data[0].get("resourcePaths", [])
    extra = overrides or {}

    def _resolve(path):  # noqa: ANN001, ANN202, PLR0911, PLR0912
        # Check overrides first
        for needle, payload in extra.items():
            if needle in path:
                return payload
        # Default responses for standard K40 bulk endpoints
        if "notifications" in path:
            return {"values": []}
        if path.endswith("/dhwCircuits"):
            return {"references": []}
        if path.endswith("/heatingCircuits"):
            return {"references": []}
        if "holidayMode" in path:
            return None
        if "awayMode" in path:
            return None
        if "powerLimitation" in path:
            return None
        if "outdoor_t1" in path:
            return None
        if path.endswith("/ventilation"):
            return {"references": []}
        if path.endswith("/zones"):
            return {"references": []}
        if "flameIndication" in path:
            return None
        if "indoor_h1" in path:
            return None
        if path.endswith("/devices"):
            return {"references": []}
        if "heatSources" in path:
            return None
        return None

    return _mock_json_response(_build_bulk_response(resource_paths, _resolve))


# ===========================================================================
# Base class - HTTP layer (existing tests, kept as-is with minor DRY-up)
# ===========================================================================


@pytest.mark.asyncio
async def test_async_http_request_success_json() -> None:
    """Test that _async_http_request returns a successful response for JSON requests."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_response = _mock_json_response({"key": "value"})
        mock_request.return_value = mock_response

        resp = await bhc._async_http_request("get", "http://test.com", req_type=1)
        assert resp.status == HTTPStatus.OK

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_success_form() -> None:
    """Test that _async_http_request returns a successful response for form requests."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_response = _mock_json_response({"key": "value"})
        mock_request.return_value = mock_response

        resp = await bhc._async_http_request("get", "http://test.com", req_type=2)
        assert resp.status == HTTPStatus.OK

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_unauthorized() -> None:
    """Test that _async_http_request raises AuthFailedError on 401 response."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.UNAUTHORIZED
        )
        with pytest.raises(AuthFailedError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_bad_request() -> None:
    """Test that _async_http_request returns None for a BAD_REQUEST on the token URL."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.BAD_REQUEST
        )
        response = await bhc._async_http_request(
            "post", "https://singlekey-id.com/auth/connect/token"
        )
        assert response is None

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_token_url_waits_longer() -> None:
    """The SingleKey token request gets TOKEN_TIMEOUT, API reads DEFAULT_TIMEOUT.

    A refresh token is spent once SingleKey has the request, so giving up on a
    slow answer after 15 s lost the session; the retry was refused.
    """
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.return_value = MagicMock(status=HTTPStatus.OK.value)
        await bhc._async_http_request("post", OAUTH_DOMAIN + OAUTH_ENDPOINT, {}, 2)
        assert mock_request.call_args.kwargs["timeout"] is TOKEN_TIMEOUT

        await bhc._async_http_request("get", "https://example.com/resource")
        assert mock_request.call_args.kwargs["timeout"] is DEFAULT_TIMEOUT

    assert TOKEN_TIMEOUT.total is not None
    assert DEFAULT_TIMEOUT.total is not None
    assert TOKEN_TIMEOUT.total > DEFAULT_TIMEOUT.total

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_not_found_returns_empty_dict() -> None:
    """Test that HTTP 404 returns empty dict (unsupported endpoint)."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.NOT_FOUND
        )
        response = await bhc._async_http_request("get", "http://test.com/missing")
        assert response == {}

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_forbidden_returns_empty_dict() -> None:
    """Test that HTTP 403 returns empty dict (unsupported endpoint)."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.FORBIDDEN
        )
        response = await bhc._async_http_request("get", "http://test.com")
        assert response == {}

    await session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [HTTPStatus.FORBIDDEN, HTTPStatus.NOT_FOUND])
async def test_async_http_request_refused_put_raises(status) -> None:  # noqa: ANN001
    """A refused write raises instead of looking like success (hass#170).

    Reads keep tolerating 403/404 (see the tests above); only PUT changed.
    """
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(None, (), status=status)
        with pytest.raises(ApiError, match=f"refused: {status.value}"):
            await bhc._async_http_request("put", "http://test.com", {"value": 1}, 1)
        # A refused write must not poison the GET not-found cache.
        assert bhc._not_found_cache == {}

    await session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [HTTPStatus.BAD_GATEWAY, HTTPStatus.GATEWAY_TIMEOUT])
async def test_async_http_request_dropped_put_raises(status) -> None:  # noqa: ANN001
    """A write the gateway never saw raises instead of passing silently (hass#219).

    Reads keep tolerating 502/504 as transient (see the tests below); a stop
    command answered with a 504 used to be reported as a success.
    """
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(None, (), status=status)
        with pytest.raises(
            ApiError, match=f"did not reach the gateway: {status.value}"
        ):
            await bhc._async_http_request("put", "http://test.com", {"value": 1}, 1)

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_other_client_error_raises_api_error() -> None:
    """Test that non-special HTTP errors raise ApiError."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.INTERNAL_SERVER_ERROR
        )
        with pytest.raises(ApiError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_timeout() -> None:
    """Test that _async_http_request raises NotRespondingError on connection timeout."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientConnectorError(None, OSError())
        with pytest.raises(NotRespondingError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_timeout_error() -> None:
    """Test that TimeoutError raises NotRespondingError."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = TimeoutError()
        with pytest.raises(NotRespondingError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_invalid_status() -> None:
    """Test that ApiError for HTTP errors other than 200/204."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_response = AsyncMock()
        mock_response.status = HTTPStatus.INTERNAL_SERVER_ERROR
        mock_request.return_value = mock_response
        with pytest.raises(ApiError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_no_content_success() -> None:
    """Test 204 NO_CONTENT is accepted."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_response = AsyncMock()
        mock_response.status = HTTPStatus.NO_CONTENT
        mock_request.return_value = mock_response
        resp = await bhc._async_http_request("put", "http://test.com")
        assert resp.status == HTTPStatus.NO_CONTENT

    await session.close()


# ===========================================================================
# _to_data
# ===========================================================================


@pytest.mark.asyncio
async def test_to_data_none_response() -> None:
    """None → None."""
    result = await HomeComAlt._to_data(None)
    assert result is None


@pytest.mark.asyncio
async def test_to_data_empty_response() -> None:
    """Falsy (empty dict / 0 / '') → None."""
    result = await HomeComAlt._to_data({})
    assert result is None


@pytest.mark.asyncio
async def test_to_data_valid_json() -> None:
    """Valid json response → parsed dict."""
    resp = _mock_json_response({"temp": 21.5})
    result = await HomeComAlt._to_data(resp)
    assert result == {"temp": 21.5}


@pytest.mark.asyncio
async def test_to_data_value_error() -> None:
    """ValueError from json() → None (graceful degradation)."""
    resp = AsyncMock()
    resp.json = AsyncMock(side_effect=ValueError("bad"))
    # resp is truthy
    resp.__bool__ = lambda self: True  # noqa: ARG005
    result = await HomeComAlt._to_data(resp)
    assert result is None


# ===========================================================================
# Property getters / setters
# ===========================================================================


@pytest.mark.asyncio
async def test_token_property() -> None:
    """Test token property getter and setter."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=True)
    original = bhc.token
    assert original is not None
    bhc.token = "new_token"
    assert bhc.token == "new_token"
    await session.close()


@pytest.mark.asyncio
async def test_refresh_token_property() -> None:
    """Test refresh token property getter and setter."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=True)
    assert bhc.refresh_token == "test_refresh"
    bhc.refresh_token = "new_refresh"
    assert bhc.refresh_token == "new_refresh"
    await session.close()


# ===========================================================================
# check_jwt
# ===========================================================================


@pytest.mark.asyncio
async def test_check_jwt_valid() -> None:
    """Test that check_jwt returns True for a valid, unexpired token."""
    session = ClientSession()
    options = _make_options()
    homecom_alt = await HomeComAlt.create(session, options, auth_provider=True)
    assert homecom_alt.check_jwt() is True
    await session.close()


@pytest.mark.asyncio
async def test_check_jwt_invalid() -> None:
    """Test that check_jwt returns False for an expired token."""
    session = ClientSession()
    options = _make_options()
    homecom_alt = await HomeComAlt.create(session, options, auth_provider=True)
    homecom_alt._options.token = create_test_jwt(
        expiration=int((datetime.now(UTC) - timedelta(days=1)).timestamp())
    )
    assert homecom_alt.check_jwt() is False
    await session.close()


@pytest.mark.asyncio
async def test_check_jwt_no_token() -> None:
    """No token → False."""
    session = ClientSession()
    bhc = HomeComAlt(session, ConnectionOptions(), auth_provider=True)
    assert bhc.check_jwt() is False
    await session.close()


@pytest.mark.asyncio
async def test_check_jwt_decode_error() -> None:
    """Corrupted token → False."""
    session = ClientSession()
    bhc = HomeComAlt(session, ConnectionOptions(token="not.a.jwt"), auth_provider=True)
    assert bhc.check_jwt() is False
    await session.close()


# ===========================================================================
# token_expires_at
# ===========================================================================


@pytest.mark.asyncio
async def test_token_expires_at_returns_exp_claim() -> None:
    """The exp claim is decoded to an aware UTC datetime."""
    session = ClientSession()
    expiration = int((datetime.now(UTC) + timedelta(hours=1)).timestamp())
    bhc = HomeComAlt(
        session,
        _make_options(token=create_test_jwt(expiration=expiration)),
        auth_provider=True,
    )
    assert bhc.token_expires_at() == datetime.fromtimestamp(expiration, UTC)
    await session.close()


@pytest.mark.asyncio
async def test_token_expires_at_unknown() -> None:
    """No token, an undecodable one or one without exp → None."""
    session = ClientSession()
    assert (
        HomeComAlt(session, ConnectionOptions(), auth_provider=True).token_expires_at()
        is None
    )
    assert (
        HomeComAlt(
            session, ConnectionOptions(token="not.a.jwt"), auth_provider=True
        ).token_expires_at()
        is None
    )
    no_exp = jwt.encode({"sub": "1234567890"}, "test_secret_key", algorithm="HS256")
    assert (
        HomeComAlt(
            session, ConnectionOptions(token=no_exp), auth_provider=True
        ).token_expires_at()
        is None
    )
    await session.close()


# ===========================================================================
# get_token
# ===========================================================================


@pytest.mark.asyncio
async def test_get_token_valid_jwt() -> None:
    """Test that get_token returns None if the JWT is still valid."""
    session = ClientSession()
    options = _make_options()
    homecom_alt = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(homecom_alt, "check_jwt", return_value=True):
        assert await homecom_alt.get_token() is None

    await session.close()


@pytest.mark.asyncio
async def test_get_token_force_bypasses_valid_jwt() -> None:
    """force=True rotates even when check_jwt() still considers the token valid.

    A token can look valid and still be refused by a peer (the bacon MQTT broker
    takes it as the password). Without force the early-return would hand back the
    very token that was just rejected.
    """
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=True)

    mock_resp = _mock_json_response(
        {"access_token": "forced_access", "refresh_token": "forced_refresh"}
    )

    with (
        patch.object(bhc, "check_jwt", return_value=True) as check_jwt,
        patch.object(
            bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
        ) as request,
    ):
        assert await bhc.get_token(force=True) is True

    assert bhc.token == "forced_access"
    assert bhc.refresh_token == "forced_refresh"
    check_jwt.assert_not_called()
    request.assert_awaited_once()

    await session.close()


@pytest.mark.asyncio
async def test_get_token_force_serialises_on_the_lock() -> None:
    """Forced refreshes still take the lock: refresh tokens are single-use."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=True)

    with (
        patch.object(bhc, "check_jwt", return_value=True),
        patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(
                return_value=_mock_json_response(
                    {"access_token": "forced_access", "refresh_token": "forced_refresh"}
                )
            ),
        ),
    ):
        await bhc._lock.acquire()
        task = asyncio.create_task(bhc.get_token(force=True))
        await asyncio.sleep(0)
        assert not task.done()
        bhc._lock.release()
        assert await task is True

    await session.close()


@pytest.mark.asyncio
async def test_get_token_concurrent_force_refreshes_once() -> None:
    """Two concurrent forced refreshes rotate the token exactly once.

    Both callers skip the check_jwt guard, so the second must notice — inside the
    lock — that the token was already rotated and return without spending a
    second single-use refresh token.
    """
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=True)

    gate = asyncio.Event()
    calls = 0

    async def fake_request(*_args: object, **_kwargs: object) -> AsyncMock:
        nonlocal calls
        calls += 1
        await gate.wait()  # hold the lock so the second caller catches up
        return _mock_json_response(
            {"access_token": "rotated_access", "refresh_token": "rotated_refresh"}
        )

    with (
        patch.object(bhc, "check_jwt", return_value=True),
        patch.object(bhc, "_async_http_request", new=fake_request),
    ):
        first = asyncio.create_task(bhc.get_token(force=True))
        second = asyncio.create_task(bhc.get_token(force=True))
        for _ in range(3):
            await asyncio.sleep(0)  # let both capture the token; one grabs the lock
        gate.set()
        results = sorted(str(r) for r in await asyncio.gather(first, second))

    assert calls == 1
    assert results == ["None", "True"]  # one refreshed, one skipped
    assert bhc.token == "rotated_access"
    assert bhc.refresh_token == "rotated_refresh"

    await session.close()


@pytest.mark.asyncio
async def test_get_token_force_auth_provider_false() -> None:
    """force=True does not turn a non-owner into a token rotator."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    with patch.object(bhc, "_async_http_request", new=AsyncMock()) as request:
        assert await bhc.get_token(force=True) is None

    request.assert_not_awaited()
    await session.close()


@pytest.mark.asyncio
async def test_get_token_auth_provider_false() -> None:
    """auth_provider=False → returns None immediately."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    result = await bhc.get_token()
    assert result is None
    await session.close()


@pytest.mark.asyncio
async def test_get_token_refresh_success() -> None:
    """Refresh token path succeeds."""
    session = ClientSession()
    options = _make_options()
    bhc = HomeComAlt(session, options, auth_provider=True)

    mock_resp = _mock_json_response(
        {
            "access_token": "new_access",
            "refresh_token": "new_refresh",
        }
    )

    with (
        patch.object(bhc, "check_jwt", return_value=False),
        patch.object(bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)),
    ):
        result = await bhc.get_token()
        assert result is True
        assert bhc.token == "new_access"
        assert bhc.refresh_token == "new_refresh"

    await session.close()


@pytest.mark.asyncio
async def test_get_token_refresh_returns_none_falls_through_to_code() -> None:
    """Refresh returns None, then code exchange succeeds."""
    session = ClientSession()
    options = _make_options()
    bhc = HomeComAlt(session, options, auth_provider=True)

    validate_result = {"access_token": "code_access", "refresh_token": "code_refresh"}

    with (
        patch.object(bhc, "check_jwt", return_value=False),
        patch.object(bhc, "_async_http_request", new=AsyncMock(return_value=None)),
        patch.object(bhc, "validate_auth", new=AsyncMock(return_value=validate_result)),
    ):
        result = await bhc.get_token()
        assert result is True
        assert bhc.token == "code_access"
        assert bhc.refresh_token == "code_refresh"
        assert bhc._options.code is None

    await session.close()


@pytest.mark.asyncio
async def test_get_token_all_fail_raises_auth_failed() -> None:
    """Both refresh and code exchange fail → AuthFailedError."""
    session = ClientSession()
    options = _make_options(refresh_token=None, code=None)
    bhc = HomeComAlt(session, options, auth_provider=True)

    with (
        patch.object(bhc, "check_jwt", return_value=False),
        patch.object(bhc, "_async_http_request", new=AsyncMock(return_value=None)),
        pytest.raises(AuthFailedError),
    ):
        await bhc.get_token()

    await session.close()


# ===========================================================================
# validate_auth
# ===========================================================================


@pytest.mark.asyncio
async def test_validate_auth_success() -> None:
    """Test that validate_auth exchanges a code for access and refresh tokens."""
    session = ClientSession()
    homecom = HomeComAlt(
        session, ConnectionOptions(code="test_code"), auth_provider=True
    )

    with patch.object(homecom, "_async_http_request", new=AsyncMock()) as mock_request:
        mock_response = AsyncMock()
        mock_response.json = AsyncMock(
            return_value={
                "access_token": "test_token",
                "refresh_token": "refresh_token",
            }
        )
        mock_request.return_value = mock_response

        token = await homecom.validate_auth("auth_code", "code_verifier")
        assert token == {"access_token": "test_token", "refresh_token": "refresh_token"}

        mock_request.assert_called_once_with(
            "post",
            OAUTH_DOMAIN + OAUTH_ENDPOINT,
            "code=auth_code&"
            + urlencode(OAUTH_PARAMS)
            + "&code_verifier=code_verifier",
            2,
        )

    await session.close()


@pytest.mark.asyncio
async def test_validate_auth_invalid_response() -> None:
    """Test AuthFailedError if the response is invalid JSON."""
    session = ClientSession()
    homecom = HomeComAlt(
        session, ConnectionOptions(code="test_code"), auth_provider=True
    )

    with patch.object(homecom, "_async_http_request", new=AsyncMock()) as mock_request:
        mock_response = AsyncMock()
        mock_response.json = AsyncMock(side_effect=ValueError("Invalid JSON"))
        mock_request.return_value = mock_response

        with pytest.raises(AuthFailedError, match="Authorization has failed"):
            await homecom.validate_auth("auth_code", "code_verifier")

    await session.close()


# ===========================================================================
# async_get_devices
# ===========================================================================


@pytest.mark.asyncio
async def test_async_get_devices_success() -> None:
    """Test async_get_devices returns device list."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    mock_resp = MagicMock()
    mock_resp.json = MagicMock(return_value=[{"id": "gw1"}])

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_devices()
        assert result == [{"id": "gw1"}]

    await session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("refused", [{}, None])
async def test_async_get_devices_refused_listing_is_empty(refused: object) -> None:
    """A 403/404/502/504 listing ({} or None) is an empty listing, not a crash.

    Regression for hass#203: a Matter-only account has no pointt gateway and
    used to die with AttributeError on .json() before bacon discovery ran.
    """
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    with patch.object(bhc, "_async_http_request", new=AsyncMock(return_value=refused)):
        assert await bhc.async_get_devices() == []

    await session.close()


# ===========================================================================
# Simple base-class getters
# ===========================================================================


@pytest.mark.asyncio
async def test_async_get_firmware() -> None:
    """Test async_get_firmware returns firmware data."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"version": "1.2.3"})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_firmware(DEVICE_ID)
        assert result == {"version": "1.2.3"}

    await session.close()


@pytest.mark.asyncio
async def test_async_get_notifications() -> None:
    """Test async_get_notifications returns notification data."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"values": [{"msg": "alert"}]})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_notifications(DEVICE_ID)
        assert result == {"values": [{"msg": "alert"}]}

    await session.close()


@pytest.mark.asyncio
async def test_async_get_system_info() -> None:
    """Test async_get_system_info returns system info."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"brand": "Bosch"})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_system_info(DEVICE_ID)
        assert result == {"brand": "Bosch"}

    await session.close()


@pytest.mark.asyncio
async def test_async_get_pv_list() -> None:
    """Test async_get_pv_list returns point value list."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"references": []})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_pv_list(DEVICE_ID)
        assert result == {"references": []}

    await session.close()


# ===========================================================================
# async_get_time (fallback logic)
# ===========================================================================


@pytest.mark.asyncio
async def test_async_get_time_first_endpoint_success() -> None:
    """First time endpoint works → return data."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"value": "2024-01-01T00:00:00"})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_get_time(DEVICE_ID)
        assert result == {"value": "2024-01-01T00:00:00"}

    await session.close()


@pytest.mark.asyncio
async def test_async_get_time_first_fails_second_succeeds() -> None:
    """First endpoint returns empty dict (404), second succeeds."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"value": "2024-06-01T12:00:00"})

    call_count = 0

    async def side_effect(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202, ARG001
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return {}  # 404 mapped to empty dict
        return mock_resp

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(side_effect=side_effect)
    ):
        result = await bhc.async_get_time(DEVICE_ID)
        assert result == {"value": "2024-06-01T12:00:00"}

    await session.close()


@pytest.mark.asyncio
async def test_async_get_time_both_fail() -> None:
    """Both endpoints fail → raises last exception."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    async def side_effect(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202, ARG001
        return {}

    with (
        patch.object(
            bhc, "_async_http_request", new=AsyncMock(side_effect=side_effect)
        ),
        pytest.raises(ApiError),
    ):
        await bhc.async_get_time(DEVICE_ID)

    await session.close()


@pytest.mark.asyncio
async def test_async_get_time_auth_failed_reraises() -> None:
    """AuthFailedError is re-raised immediately, not caught."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    with (
        patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(side_effect=AuthFailedError("auth")),
        ),
        pytest.raises(AuthFailedError),
    ):
        await bhc.async_get_time(DEVICE_ID)

    await session.close()


# ===========================================================================
# async_action_universal_get
# ===========================================================================


@pytest.mark.asyncio
async def test_async_action_universal_get() -> None:
    """Test async_action_universal_get returns endpoint data."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)
    mock_resp = _mock_json_response({"value": 42})

    with patch.object(
        bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)
    ):
        result = await bhc.async_action_universal_get(DEVICE_ID, "/some/path")
        assert result == {"value": 42}

    await session.close()


@pytest.mark.asyncio
async def test_async_action_universal_put() -> None:
    """Test async_action_universal_put writes endpoint value."""
    session = ClientSession()
    bhc = HomeComAlt(session, _make_options(), auth_provider=False)

    with patch.object(bhc, "_async_http_request", new=AsyncMock()) as mock_req:
        await bhc.async_action_universal_put(DEVICE_ID, "/some/path", 21)
        assert mock_req.await_args.args[0] == "put"
        assert mock_req.await_args.args[2] == {"value": 21}

    await session.close()


# ===========================================================================
# HomeComGeneric
# ===========================================================================


@pytest.mark.asyncio
async def test_generic_async_update() -> None:
    """Test HomeComGeneric async_update returns device data."""
    session = ClientSession()
    dev = HomeComGeneric(session, _make_options(), DEVICE_ID, auth_provider=False)

    result = await dev.async_update(DEVICE_ID)
    assert result.device == DEVICE_ID
    assert result.firmware == []
    assert result.notifications == []

    await session.close()


# ===========================================================================
# HomeComRac
# ===========================================================================


def _make_rac(session):  # noqa: ANN001, ANN202
    return HomeComRac(session, _make_options(), DEVICE_ID, auth_provider=False)


@pytest.mark.asyncio
async def test_rac_async_update() -> None:
    """Test RAC async_update returns populated device data via bulk request."""
    session = ClientSession()
    rac = _make_rac(session)

    # The real bulk endpoint echoes back resource paths WITHOUT the
    # "/resource" prefix that callers send; the parser maps them back.
    bulk_response = _mock_json_response(
        [
            {
                "gatewayId": DEVICE_ID,
                "resourcePaths": [
                    {
                        "resourcePath": "/notifications",
                        "serverStatus": 200,
                        "gatewayResponse": {
                            "status": 200,
                            "payload": {"values": [{"code": 1}]},
                        },
                    },
                    {
                        "resourcePath": "/airConditioning/standardFunctions",
                        "serverStatus": 200,
                        "gatewayResponse": {
                            "status": 200,
                            "payload": {"references": [{"id": "s1"}]},
                        },
                    },
                    {
                        "resourcePath": "/airConditioning/advancedFunctions",
                        "serverStatus": 200,
                        "gatewayResponse": {
                            "status": 200,
                            "payload": {"references": [{"id": "a1"}]},
                        },
                    },
                    {
                        "resourcePath": "/airConditioning/switchPrograms/list",
                        "serverStatus": 200,
                        "gatewayResponse": {
                            "status": 200,
                            "payload": {"references": [{"id": "sw1"}]},
                        },
                    },
                ],
            }
        ]
    )

    async def route_request(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return bulk_response
        return _mock_json_response({})

    with patch.object(
        rac, "_async_http_request", new=AsyncMock(side_effect=route_request)
    ):
        result = await rac.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert result.stardard_functions == [{"id": "s1"}]
    assert result.advanced_functions == [{"id": "a1"}]
    assert result.switch_programs == [{"id": "sw1"}]
    assert result.notifications == [{"code": 1}]

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_control() -> None:
    """Test RAC async_control sends put request with value."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_control(DEVICE_ID, "on")
        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert call_args[0][0] == "put"
        assert call_args[0][2] == {"value": "on"}
        assert call_args[0][3] == JSON

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_turn_on() -> None:
    """Test RAC async_turn_on sends on control."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "async_control", new=AsyncMock()) as mock_ctrl:
        await rac.async_turn_on(DEVICE_ID)
        mock_ctrl.assert_called_once_with(DEVICE_ID, "on")

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_turn_off() -> None:
    """Test RAC async_turn_off sends off control."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "async_control", new=AsyncMock()) as mock_ctrl:
        await rac.async_turn_off(DEVICE_ID)
        mock_ctrl.assert_called_once_with(DEVICE_ID, "off")

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_temperature_rounds() -> None:
    """Test RAC set temperature rounds to nearest 0.5."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_temperature(DEVICE_ID, 22.456)
        call_args = mock_req.call_args
        assert call_args[0][2] == {"value": 22.5}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_hvac_mode_off() -> None:
    """'off' mode sends 'off' control."""
    session = ClientSession()
    rac = _make_rac(session)

    with (
        patch.object(rac, "async_control", new=AsyncMock()) as mock_ctrl,
        patch.object(rac, "_async_http_request", new=AsyncMock()),
    ):
        await rac.async_set_hvac_mode(DEVICE_ID, "off")
        mock_ctrl.assert_called_once_with(DEVICE_ID, "off")

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_hvac_mode_heating() -> None:
    """Non-off mode sends 'on' control then sets mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with (
        patch.object(rac, "async_control", new=AsyncMock()) as mock_ctrl,
        patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req,
    ):
        await rac.async_set_hvac_mode(DEVICE_ID, "heating")
        mock_ctrl.assert_called_once_with(DEVICE_ID, "on")
        assert mock_req.call_args[0][2] == {"value": "heating"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_plasmacluster_true() -> None:
    """Test RAC set plasmacluster to on when True."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_plasmacluster(DEVICE_ID, True)  # noqa: FBT003
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_setback_mode_true() -> None:
    """Test RAC set setback mode to on when True."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_setback_mode(DEVICE_ID, True)  # noqa: FBT003
        assert mock_req.call_args[0][1].endswith("/airConditioning/setbackMode")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_setback_mode_false() -> None:
    """Test RAC set setback mode to off when False."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_setback_mode(DEVICE_ID, False)  # noqa: FBT003
        assert mock_req.call_args[0][2] == {"value": "off"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_plasmacluster_false() -> None:
    """Test RAC set plasmacluster to off when False."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_plasmacluster(DEVICE_ID, False)  # noqa: FBT003
        assert mock_req.call_args[0][2] == {"value": "off"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_boost() -> None:
    """Test RAC set boost mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_boost(DEVICE_ID, True)  # noqa: FBT003
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_eco() -> None:
    """Test RAC set eco mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_eco(DEVICE_ID, False)  # noqa: FBT003
        assert mock_req.call_args[0][2] == {"value": "off"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_fan_mode() -> None:
    """Test RAC set fan mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_fan_mode(DEVICE_ID, "high")
        assert mock_req.call_args[0][2] == {"value": "high"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_vertical_swing() -> None:
    """Test RAC set vertical swing mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_vertical_swing_mode(DEVICE_ID, "swing")
        assert mock_req.call_args[0][2] == {"value": "swing"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_set_horizontal_swing() -> None:
    """Test RAC set horizontal swing mode."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_set_horizontal_swing_mode(DEVICE_ID, "auto")
        assert mock_req.call_args[0][2] == {"value": "auto"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_switch_program() -> None:
    """Test RAC switch program."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_switch_program(DEVICE_ID, "prog1")
        assert mock_req.call_args[0][2] == {"value": "prog1"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_control_program() -> None:
    """Test RAC control program."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_control_program(DEVICE_ID, "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_rac_time_on() -> None:
    """Test RAC time on setting."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_time_on(DEVICE_ID, 30)
        assert mock_req.call_args[0][2] == {"value": 30}
        assert "/on" in mock_req.call_args[0][1]

    await session.close()


@pytest.mark.asyncio
async def test_rac_time_off() -> None:
    """Test RAC time off setting."""
    session = ClientSession()
    rac = _make_rac(session)

    with patch.object(rac, "_async_http_request", new=AsyncMock()) as mock_req:
        await rac.async_time_off(DEVICE_ID, 60)
        assert mock_req.call_args[0][2] == {"value": 60}
        assert "/off" in mock_req.call_args[0][1]

    await session.close()


# ===========================================================================
# HomeComK40
# ===========================================================================


def _make_k40(session):  # noqa: ANN001, ANN202
    return HomeComK40(session, _make_options(), DEVICE_ID, auth_provider=False)


@pytest.mark.asyncio
async def test_k40_async_update_with_dhw_and_hc() -> None:  # noqa: C901, PLR0915
    """Test full K40 update with DHW and HC circuits."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001, C901, PLR0915
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202, PLR0911, PLR0912, C901
                if path.endswith("/dhwCircuits"):
                    return {"references": [{"id": "/dhwCircuits/dhw1"}]}
                if path.endswith("/heatingCircuits"):
                    return {"references": [{"id": "/heatingCircuits/hc1"}]}
                # Per-DHW endpoints, read in two bulk requests
                if "dhwCircuits" in path:
                    dhw = {
                        "operationMode": {"value": "auto"},
                        "actualTemp": {"value": 45.0},
                        "charge": {"value": "off"},
                        "chargeRemainingTime": {"value": 10},
                        "chargeDuration": {"value": 60},
                        "singleChargeSetpoint": {"value": 55},
                        "currentTemperatureLevel": {
                            "value": "high",
                            "allowedValues": ["off", "high", "low"],
                        },
                    }
                    if "temperatureLevels/" in path:
                        return {"value": 60 if path.endswith("/high") else 40}
                    return dhw.get(path.rsplit("/", 1)[-1])
                if path.endswith("additionalHeater/operationMode"):
                    return {"value": "auto"}
                if path.endswith("silentMode/enabled"):
                    return {"value": "off"}
                if "holidayMode" in path:
                    return {"value": "off"}
                if "awayMode" in path:
                    return {"value": "off"}
                if "powerLimitation" in path:
                    return {"value": "off"}
                if "outdoor_t1" in path:
                    return {"value": 5.0}
                if "indoor_h1" in path:
                    return {"value": 43.5}
                if "flameIndication" in path:
                    return {"value": "ch"}
                if "heatPumpType" in path:
                    return {"value": "airToWater"}
                if "numberOfStarts" in path:
                    return {"value": 100}
                if "returnTemperature" in path:
                    return {"value": 30}
                if "actualSupplyTemperature" in path:
                    return {"value": 35}
                if "actualModulation" in path:
                    return {"value": 50}
                if "compressor/status" in path:
                    return {"value": "defrost"}
                if "collectorInflowTemp" in path:
                    return {"value": 10}
                if "collectorOutflowTemp" in path:
                    return {"value": 8}
                if "actualHeatDemand" in path:
                    return {"value": 80}
                if "workingTime" in path:
                    return {"value": 5000}
                if "totalConsumption" in path:
                    return {"value": 1234}
                if "systemPressure" in path:
                    return {"value": 1.5}
                # Per-HC endpoints
                if "heatingCircuits" in path and "operationMode" in path:
                    return {"value": "auto"}
                if "heatingCircuits" in path and "currentSuWiMode" in path:
                    return {"value": "summer"}
                if "heatingCircuits" in path and "suWiSwitchMode" in path:
                    return {"value": "automatic", "writeable": 1}
                if "heatingCircuits" in path and "heatCoolMode" in path:
                    return {"value": "heat"}
                if "heatingCircuits" in path and "roomtemperature" in path:
                    return {"value": 21.5}
                if "heatingCircuits" in path and "actualHumidity" in path:
                    return {"value": 55}
                if "heatingCircuits" in path and "manualRoomSetpoint" in path:
                    return {"value": 20}
                if "heatingCircuits" in path and "currentRoomSetpoint" in path:
                    return {"value": 21}
                if "heatingCircuits" in path and "temporaryRoomSetpoint" in path:
                    return {"value": 22.5}
                if "heatingCircuits" in path and "cooling/roomTempSetpoint" in path:
                    return {"value": 25}
                if "heatingCircuits" in path and "maxSupply" in path:
                    return {"value": 90}
                if "heatingCircuits" in path and "minSupply" in path:
                    return {"value": 20}
                if "heatingCircuits" in path and "heatCurveMax" in path:
                    return {"value": 75}
                if "heatingCircuits" in path and "heatCurveMin" in path:
                    return {"value": 20}
                if "heatingCircuits" in path and "supplyTemperatureSetpoint" in path:
                    return {"value": 39}
                if "heatingCircuits" in path and "nightSwitchMode" in path:
                    return {"value": "off"}
                if "heatingCircuits" in path and "control" in path:
                    return {"value": "weather"}
                if "heatingCircuits" in path and "nightThreshold" in path:
                    return {"value": 21}
                if "heatingCircuits" in path and "roomInfluence" in path:
                    return {"value": 3}
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        if "dhwCircuits" in url:
            msg = f"DHW values must come from the bulk, not GET {url}"
            raise AssertionError(msg)
        if "energy/historyEntries" in url:
            return _mock_json_response({"value": 1})
        if "energy/historyHourly" in url:
            return _mock_json_response({"value": []})
        if "energy/history" in url:
            return _mock_json_response({"value": []})
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert isinstance(result.dhw_circuits, list)
    assert len(result.dhw_circuits) == 1
    # tempLevel should have 'high' and 'low' (not 'off')
    assert "high" in result.dhw_circuits[0]["tempLevel"]
    assert "low" in result.dhw_circuits[0]["tempLevel"]
    assert "off" not in result.dhw_circuits[0]["tempLevel"]
    assert result.dhw_circuits[0]["tempLevel"]["high"] == {"value": 60}
    assert result.dhw_circuits[0]["tempLevel"]["low"] == {"value": 40}
    dhw = result.dhw_circuits[0]
    assert dhw["operationMode"] == {"value": "auto"}
    assert dhw["actualTemp"] == {"value": 45.0}
    assert dhw["charge"] == {"value": "off"}
    assert dhw["chargeRemainingTime"] == {"value": 10}
    assert dhw["chargeDuration"] == {"value": 60}
    assert dhw["singleChargeSetpoint"] == {"value": 55}
    assert result.additional_heater == {"value": "auto"}
    assert result.silent_mode == {"value": "off"}
    assert isinstance(result.heating_circuits, list)
    assert len(result.heating_circuits) == 1
    hc = result.heating_circuits[0]
    assert hc["currentSuWiMode"] == {"value": "summer"}
    assert hc["suWiSwitchMode"] == {"value": "automatic", "writeable": 1}
    assert hc["maxSupply"] == {"value": 90}
    assert hc["minSupply"] == {"value": 20}
    assert hc["heatCurveMax"] == {"value": 75}
    assert hc["heatCurveMin"] == {"value": 20}
    assert hc["supplyTemperatureSetpoint"] == {"value": 39}
    assert hc["nightSwitchMode"] == {"value": "off"}
    assert hc["control"] == {"value": "weather"}
    assert hc["nightThreshold"] == {"value": 21}
    assert hc["roomInfluence"] == {"value": 3}
    assert hc["temporaryRoomSetpoint"] == {"value": 22.5}
    assert result.flame_indication == {"value": "ch"}
    assert result.indoor_humidity == {"value": 43.5}
    assert result.heat_sources["compressorStatus"] == {"value": "defrost"}
    assert result.energy_history == {"value": []}
    assert result.zones == {}
    assert result.devices == {}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_empty_references() -> None:
    """K40 update when DHW, HC, ventilation, zones, and devices have no references."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _k40_bulk_route(url, args, kwargs)
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.dhw_circuits == {}
    assert result.heating_circuits == {}
    assert result.ventilation == {}
    assert result.zones == {}
    assert result.devices == {}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_with_ventilation() -> None:
    """K40 update with ventilation zones populated."""
    session = ClientSession()
    k40 = _make_k40(session)

    vent_substring_values: dict[str, object] = {
        "exhaustFanLevel": {"value": 3},
        "maxIndoorAirQuality": {"value": 80},
        "maxRelativeHumidity": {"value": 60},
        "operationMode": {"value": "auto"},
        "exhaustTemp": {"value": 22},
        "extractTemp": {"value": 23},
        "internalAirQuality": {"value": 90},
        "internalHumidity": {"value": 50},
        "outdoorTemp": {"value": 5},
        "supplyTemp": {"value": 20},
        "summerBypass/enable": {"value": "off"},
        "summerBypass/duration": {"value": 8},
        "summerBypass/flapPower": {"value": 100},
        "summerBypass/minSupplyTemperature": {"value": 18},
        "summerBypass/passiveCoolingSetpoint": {"value": 24},
        "demand/indoorAirQuality": {"value": 70},
        "demand/relativeHumidity": {"value": 55},
        "filter/remainingTime": {"value": 21228, "unitOfMeasure": "mins"},
    }

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202
                if path.endswith("/ventilation"):
                    return {"references": [{"id": "/ventilation/zone1"}]}
                # Per-ventilation zone endpoints
                if "ventilation" in path:
                    for needle, payload in vent_substring_values.items():
                        if needle in path:
                            return payload
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert isinstance(result.ventilation, list)
    assert len(result.ventilation) == 1
    assert result.ventilation[0]["exhaustFanLevel"] == {"value": 3}
    assert result.ventilation[0]["summerBypassFlapPower"] == {"value": 100}
    assert result.ventilation[0]["summerBypassMinSupply"] == {"value": 18}
    assert result.ventilation[0]["summerBypassPassiveCooling"] == {"value": 24}
    assert result.ventilation[0]["filterRemainingTime"] == {
        "value": 21228,
        "unitOfMeasure": "mins",
    }

    await session.close()


@pytest.mark.asyncio
async def test_k40_ventilation_summer_bypass_diagnostics_getters() -> None:
    """The new summer-bypass diagnostic getters issue GETs and parse responses."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 100})),
    ):
        assert await k40.async_get_ventilation_summer_flap_power(
            DEVICE_ID, "zone1"
        ) == {"value": 100}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 18})),
    ):
        assert await k40.async_get_ventilation_summer_min_supply(
            DEVICE_ID, "zone1"
        ) == {"value": 18}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 24})),
    ):
        assert await k40.async_get_ventilation_summer_passive_cooling(
            DEVICE_ID, "zone1"
        ) == {"value": 24}

    await session.close()


# ---------------------------------------------------------------------------
# K40 individual methods
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k40_dhw_operation_mode_get_put() -> None:
    """Test K40 DHW operation mode get and put."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "auto"})),
    ) as mock_req:
        result = await k40.async_get_dhw_operation_mode(DEVICE_ID, "dhw1")
        assert result == {"value": "auto"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_dhw_operation_mode(DEVICE_ID, "dhw1", "manual")
        assert mock_req.call_args[0][2] == {"value": "manual"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_operation_mode_get_put() -> None:
    """Test K40 HC operation mode get and put."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "auto"})),
    ) as mock_req:
        result = await k40.async_get_hc_operation_mode(DEVICE_ID, "hc1")
        assert result == {"value": "auto"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_hc_operation_mode(DEVICE_ID, "hc1", "manual")
        assert mock_req.call_args[0][2] == {"value": "manual"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_suwi_mode() -> None:
    """Test K40 HC summer/winter mode get and put."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "summer"})),
    ) as mock_req:
        result = await k40.async_get_hc_suwi_mode(DEVICE_ID, "hc1")
        assert result == {"value": "summer"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_hc_suwi_mode(DEVICE_ID, "hc1", "winter")
        assert mock_req.call_args[0][2] == {"value": "winter"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_suwi_switch_mode() -> None:
    """The writable summer/winter setting is suWiSwitchMode (hass#170)."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "automatic"})),
    ) as mock_req:
        result = await k40.async_get_hc_suwi_switch_mode(DEVICE_ID, "hc1")
        assert result == {"value": "automatic"}
        assert mock_req.call_args[0][0] == "get"
        assert mock_req.call_args[0][1].endswith("/heatingCircuits/hc1/suWiSwitchMode")

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_hc_suwi_switch_mode(DEVICE_ID, "hc1", "forced")
        assert mock_req.call_args[0][0] == "put"
        assert mock_req.call_args[0][1].endswith("/heatingCircuits/hc1/suWiSwitchMode")
        assert mock_req.call_args[0][2] == {"value": "forced"}

    await session.close()


@pytest.mark.asyncio
async def test_icom_inherits_hc_suwi_switch_mode_put() -> None:
    """Icom writes the setting through the inherited K40 method."""
    session = ClientSession()
    icom = _make_icom(session)

    with patch.object(icom, "_async_http_request", new=AsyncMock()) as mock_req:
        await icom.async_put_hc_suwi_switch_mode(DEVICE_ID, "hc1", "cooling")
        assert mock_req.call_args[0][1].endswith("/heatingCircuits/hc1/suWiSwitchMode")
        assert mock_req.call_args[0][2] == {"value": "cooling"}

    await session.close()


@pytest.mark.asyncio
async def test_icom_set_hc_active_switch_program() -> None:
    """The A/B program choice is a PUT on activeSwitchProgram."""
    session = ClientSession()
    icom = _make_icom(session)

    with patch.object(icom, "_async_http_request", new=AsyncMock()) as mock_req:
        await icom.async_set_hc_active_switch_program(DEVICE_ID, "hc1", "B")
        assert mock_req.call_args[0][1].endswith(
            "/heatingCircuits/hc1/activeSwitchProgram"
        )
        assert mock_req.call_args[0][2] == {"value": "B"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_heatcool_mode() -> None:
    """Test K40 HC heat/cool mode get and put."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "heat"})),
    ) as mock_req:
        result = await k40.async_get_hc_heatcool_mode(DEVICE_ID, "hc1")
        assert result == {"value": "heat"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_hc_heatcool_mode(DEVICE_ID, "hc1", "cool")
        assert mock_req.call_args[0][2] == {"value": "cool"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_away_holiday_mode() -> None:
    """Test K40 away and holiday mode get and put."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "on"})),
    ):
        result = await k40.async_get_away_mode(DEVICE_ID)
        assert result == {"value": "on"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_away_mode(DEVICE_ID, "off")
        assert mock_req.call_args[0][2] == {"value": "off"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "off"})),
    ):
        result = await k40.async_get_holiday_mode(DEVICE_ID)
        assert result == {"value": "off"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_holiday_mode(DEVICE_ID, "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_heat_source_getters() -> None:
    """Test K40 heat source getter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    for method_name in (
        "async_get_hs_type",
        "async_get_hs_pump_type",
        "async_get_hs_starts",
        "async_get_hs_return_temp",
        "async_get_hs_supply_temp",
        "async_get_hs_modulation",
        "async_get_hs_brine_inflow_temp",
        "async_get_hs_brine_outflow_temp",
        "async_get_hs_heat_demand",
        "async_get_hs_working_time",
        "async_get_hs_total_consumption",
        "async_get_hs_system_pressure",
        "async_get_power_limitation",
        "async_get_outdoor_temp",
    ):
        with patch.object(
            k40,
            "_async_http_request",
            new=AsyncMock(return_value=_mock_json_response({"value": 42})),
        ):
            result = await getattr(k40, method_name)(DEVICE_ID)
            assert result == {"value": 42}, f"{method_name} failed"

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_room_temp_and_setpoints() -> None:
    """Test K40 HC room temperature and setpoint methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 21.5})),
    ):
        assert await k40.async_get_hc_room_temp(DEVICE_ID, "hc1") == {"value": 21.5}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 55})),
    ):
        assert await k40.async_get_hc_actual_humidity(DEVICE_ID, "hc1") == {"value": 55}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 20})),
    ):
        assert await k40.async_get_hc_manual_room_setpoint(DEVICE_ID, "hc1") == {
            "value": 20
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_hc_manual_room_setpoint(DEVICE_ID, "hc1", "22")
        assert mock_req.call_args[0][2] == {"value": "22"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 21})),
    ):
        assert await k40.async_get_hc_current_room_setpoint(DEVICE_ID, "hc1") == {
            "value": 21
        }

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 25})),
    ):
        assert await k40.async_get_hc_cooling_room_temp_setpoint(DEVICE_ID, "hc1") == {
            "value": 25
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_hc_cooling_room_temp_setpoint(DEVICE_ID, "hc1", "24")
        assert mock_req.call_args[0][2] == {"value": "24"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "underfloor"})),
    ):
        assert await k40.async_get_hc_heating_type(DEVICE_ID, "hc1") == {
            "value": "underfloor"
        }

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "room"})),
    ):
        assert await k40.async_get_hc_control_type(DEVICE_ID, "hc1") == {
            "value": "room"
        }

    await session.close()


@pytest.mark.asyncio
async def test_k40_dhw_charge_methods() -> None:
    """Test K40 DHW charge-related methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "off"})),
    ):
        assert await k40.async_get_dhw_charge(DEVICE_ID, "dhw1") == {"value": "off"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_dhw_charge(DEVICE_ID, "dhw1", "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 10})),
    ):
        assert await k40.async_get_dhw_charge_remaining_time(DEVICE_ID, "dhw1") == {
            "value": 10
        }

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 30})),
    ):
        assert await k40.async_get_dhw_charge_duration(DEVICE_ID, "dhw1") == {
            "value": 30
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_dhw_charge_duration(DEVICE_ID, "dhw1", "45")
        assert mock_req.call_args[0][2] == {"value": "45"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 55})),
    ):
        assert await k40.async_get_dhw_charge_setpoint(DEVICE_ID, "dhw1") == {
            "value": 55
        }

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 45})),
    ):
        assert await k40.async_get_dhw_actual_temp(DEVICE_ID, "dhw1") == {"value": 45}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "high"})),
    ):
        assert await k40.async_get_dhw_current_temp_level(DEVICE_ID, "dhw1") == {
            "value": "high"
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_dhw_current_temp_level(DEVICE_ID, "dhw1", "low")
        assert mock_req.call_args[0][2] == {"value": "low"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 60})),
    ):
        assert await k40.async_get_dhw_temp_level(DEVICE_ID, "dhw1", "high") == {
            "value": 60
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_dhw_temp_level(DEVICE_ID, "dhw1", "high", "65")
        assert mock_req.call_args[0][2] == {"value": "65"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_get_consumption_payload_present() -> None:
    """Test consumption when payload key is present."""
    session = ClientSession()
    k40 = _make_k40(session)
    bulk_resp = _mock_json_response(
        [
            {
                "resourcePaths": [
                    {
                        "gatewayResponse": {
                            "payload": {"value": 123},
                        },
                    }
                ],
            }
        ]
    )

    with patch.object(
        k40, "_async_http_request", new=AsyncMock(return_value=bulk_resp)
    ):
        result = await k40.async_get_consumption(DEVICE_ID, "dhw", "2024-01-01")
        assert result == {"value": 123}

    await session.close()


@pytest.mark.asyncio
async def test_k40_get_consumption_no_payload() -> None:
    """Test consumption when payload key is absent (falls to except)."""
    session = ClientSession()
    k40 = _make_k40(session)
    bulk_resp = _mock_json_response(
        [
            {
                "resourcePaths": [
                    {
                        "gatewayResponse": {
                            "errorCode": 404,
                        },
                    }
                ],
            }
        ]
    )

    with patch.object(
        k40, "_async_http_request", new=AsyncMock(return_value=bulk_resp)
    ):
        result = await k40.async_get_consumption(DEVICE_ID, "total", "2024-01")
        assert result == {"errorCode": 404}

    await session.close()


@pytest.mark.asyncio
async def test_k40_pool_getters_and_setters() -> None:
    """Test K40 swimming pool get and put methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 29.9})),
    ):
        assert await k40.async_get_pool_current_temp(DEVICE_ID) == {"value": 29.9}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 29.0})),
    ):
        assert await k40.async_get_pool_setpoint_temp(DEVICE_ID) == {"value": 29.0}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_pool_setpoint_temp(DEVICE_ID, 30.5)
        assert mock_req.call_args[0][2] == {"value": 30.5}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "on"})),
    ):
        assert await k40.async_get_pool_enabled(DEVICE_ID) == {"value": "on"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_pool_enabled(DEVICE_ID, "off")
        assert mock_req.call_args[0][2] == {"value": "off"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "withHeating"})),
    ):
        assert await k40.async_get_pool_additional_heater_mode(DEVICE_ID) == {
            "value": "withHeating"
        }

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_put_pool_additional_heater_mode(DEVICE_ID, "always")
        assert mock_req.call_args[0][2] == {"value": "always"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_with_pool() -> None:
    """K40 update populates the pool namespace when present."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202, PLR0911
                if "recordings" in path and "pool" in path:
                    # one real hour + filler for the not-yet-started hours
                    return [{"c": 3, "y": 4.5}, {"c": 0, "y": 1}]
                if "recordings" in path:
                    return []
                if path.endswith("/pool/currentTemp"):
                    return {"value": 29.9}
                if path.endswith("/pool/setpointTemp"):
                    return {"value": 29.0}
                if path.endswith("/pool/enabled"):
                    return {"value": "on"}
                if "pool/additionalHeater" in path:
                    return {"value": "withHeating"}
                if path.endswith("/dhwCircuits"):
                    return {"references": []}
                if path.endswith("/heatingCircuits"):
                    return {"references": []}
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        if "energy/historyEntries" in url:
            return _mock_json_response({"value": 1})
        if "energy/history" in url:
            return _mock_json_response({"value": []})
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.pool is not None
    assert result.pool["currentTemp"] == {"value": 29.9}
    assert result.pool["setpointTemp"] == {"value": 29.0}
    assert result.pool["enabled"] == {"value": "on"}
    assert result.pool["additionalHeaterMode"] == {"value": "withHeating"}
    # The per-poll burner recordings are gone (hass gap analysis B5).
    assert "dayconsumption" not in result.pool
    assert "dayconsumption" not in result.heat_sources

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_without_pool() -> None:
    """K40 update leaves pool as None on devices without a pool circuit."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _k40_bulk_route(url, args, kwargs)
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.pool is None

    await session.close()


_SOLAR_CIRCUIT_VALUES = {
    "/collectorTemperature": 68.4,
    "/solarYield": 123,
    "/dhwTankBottomTemperature": 41.2,
    "/dhwTankTemperature": 55.1,
    "/maxCylinderTemperature": 80,
}


@pytest.mark.asyncio
async def test_k40_async_update_with_solar_circuits() -> None:
    """K40 update populates solar circuits and their per-circuit values."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202
                if path.endswith("/solarCircuits"):
                    return {"references": [{"id": "/solarCircuits/sc1"}]}
                if path.endswith("/dhwCircuits"):
                    return {"references": []}
                if path.endswith("/heatingCircuits"):
                    return {"references": []}
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        for suffix, value in _SOLAR_CIRCUIT_VALUES.items():
            if url.endswith(suffix):
                return _mock_json_response({"value": value})
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.solar_circuits is not None
    assert len(result.solar_circuits) == 1
    circuit = result.solar_circuits[0]
    assert circuit["id"] == "/solarCircuits/sc1"
    assert circuit["collectorTemperature"] == {"value": 68.4}
    assert circuit["solarYield"] == {"value": 123}
    assert circuit["dhwTankTemperature"] == {"value": 55.1}
    assert circuit["dhwTankBottomTemperature"] == {"value": 41.2}
    assert circuit["maxCylinderTemperature"] == {"value": 80}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_without_solar_circuits() -> None:
    """K40 update yields an empty list on systems without solar collectors."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _k40_bulk_route(url, args, kwargs)
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.solar_circuits == []

    await session.close()


@pytest.mark.asyncio
async def test_k40_ventilation_setters() -> None:
    """Test ventilation setter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_ventilation_mode(DEVICE_ID, "zone1", "manual")
        assert mock_req.call_args[0][2] == {"value": "manual"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_ventilation_summer_enable(DEVICE_ID, "zone1", "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_ventilation_summer_duration(DEVICE_ID, "zone1", 8)
        assert mock_req.call_args[0][2] == {"value": 8}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_ventilation_demand_quality(DEVICE_ID, "zone1", "high")
        assert mock_req.call_args[0][2] == {"value": "high"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_ventilation_demand_humidity(DEVICE_ID, "zone1", "60")
        assert mock_req.call_args[0][2] == {"value": "60"}

    await session.close()


# ---------------------------------------------------------------------------
# K40 new API methods - zones, HC extensions, flame, energy, humidity, devices
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k40_zone_methods() -> None:
    """Test K40 zone getter and setter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response({"references": [{"id": "/zones/zn1"}]})
        ),
    ):
        result = await k40.async_get_zones(DEVICE_ID)
        assert result == {"references": [{"id": "/zones/zn1"}]}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 23.5})),
    ):
        result = await k40.async_get_zone_temp_actual(DEVICE_ID, "zn1")
        assert result == {"value": 23.5}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 21})),
    ):
        result = await k40.async_get_zone_manual_temp_heating(DEVICE_ID, "zn1")
        assert result == {"value": 21}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_zone_manual_temp_heating(DEVICE_ID, "zn1", 22.0)
        assert mock_req.call_args[0][2] == {"value": 22.0}

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_new_getters() -> None:
    """Test K40 new HC getter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    for method_name in (
        "async_get_hc_max_supply",
        "async_get_hc_min_supply",
        "async_get_hc_max_flow_temp",
        "async_get_hc_suwi_threshold",
        "async_get_hc_temp_level_comfort2",
        "async_get_hc_temp_level_eco",
        "async_get_hc_actual_supply_temp",
        "async_get_hc_heat_curve_max",
        "async_get_hc_heat_curve_min",
        "async_get_hc_supply_temp_setpoint",
        "async_get_hc_night_switch_mode",
        "async_get_hc_control",
        "async_get_hc_night_threshold",
        "async_get_hc_room_influence",
    ):
        with patch.object(
            k40,
            "_async_http_request",
            new=AsyncMock(return_value=_mock_json_response({"value": 42})),
        ):
            result = await getattr(k40, method_name)(DEVICE_ID, "hc1")
            assert result == {"value": 42}, f"{method_name} failed"

    await session.close()


@pytest.mark.asyncio
async def test_k40_hc_new_setters() -> None:
    """Test K40 new HC setter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    setters = (
        ("async_set_hc_max_supply", "90"),
        ("async_set_hc_min_supply", "20"),
        ("async_set_hc_max_flow_temp", 38),
        ("async_set_hc_suwi_threshold", 19),
        ("async_set_hc_temp_level_comfort2", 21),
        ("async_set_hc_temp_level_eco", 20),
        ("async_put_hc_control_type", "wdcsimplified"),
        ("async_set_hc_heat_curve_max", "75"),
        ("async_set_hc_heat_curve_min", "20"),
        ("async_set_hc_night_switch_mode", "on"),
        ("async_set_hc_control", "weather"),
        ("async_set_hc_night_threshold", "21"),
        ("async_set_hc_room_influence", "3"),
    )

    for method_name, val in setters:
        with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
            await getattr(k40, method_name)(DEVICE_ID, "hc1", val)
            assert mock_req.call_args[0][2] == {"value": val}, f"{method_name} failed"

    await session.close()


@pytest.mark.asyncio
async def test_k40_hs_flame_indication() -> None:
    """Test K40 flame indication getter."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "ch"})),
    ):
        result = await k40.async_get_hs_flame_indication(DEVICE_ID)
        assert result == {"value": "ch"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_energy_history() -> None:
    """Test K40 energy history getter."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "historyEntries" in url:
            return _mock_json_response({"value": 5})
        return _mock_json_response(
            {"value": [{"d": "19-02-2026", "T": 5.5, "gCh": 106.38}]}
        )

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_get_energy_history(DEVICE_ID)
        assert result == {"value": [{"d": "19-02-2026", "T": 5.5, "gCh": 106.38}]}

    await session.close()


@pytest.mark.asyncio
async def test_k40_indoor_humidity() -> None:
    """Test K40 indoor humidity getter."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 43.5})),
    ):
        result = await k40.async_get_indoor_humidity(DEVICE_ID)
        assert result == {"value": 43.5}

    await session.close()


@pytest.mark.asyncio
async def test_k40_devices_and_child_lock() -> None:
    """Test K40 devices list and child lock get/set."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response(
                {"references": [{"id": "/devices/device1"}]}
            )
        ),
    ):
        result = await k40.async_get_devices_list(DEVICE_ID)
        assert result == {"references": [{"id": "/devices/device1"}]}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "false"})),
    ):
        result = await k40.async_get_child_lock(DEVICE_ID, "device1")
        assert result == {"value": "false"}

    with patch.object(k40, "_async_http_request", new=AsyncMock()) as mock_req:
        await k40.async_set_child_lock(DEVICE_ID, "device1", "true")
        assert mock_req.call_args[0][2] == {"value": "true"}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_filters_zone_metadata_refs() -> None:
    """K40 update excludes /zones/deviceTypeAllowed and /zones/list from zones."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _k40_bulk_route(
                url,
                args,
                kwargs,
                overrides={
                    "/zones": {
                        "references": [
                            {"id": "/zones/deviceTypeAllowed"},
                            {"id": "/zones/list"},
                            {"id": "/zones/zn1"},
                        ]
                    },
                },
            )
        if "zones" in url and "temperatureActual" in url:
            return _mock_json_response({"value": 22.0})
        if "zones" in url and "manualTemperatureHeating" in url:
            return _mock_json_response({"value": 20})
        if "zones" in url and "userMode" in url:
            return _mock_json_response({"value": "auto"})
        if "zones" in url and "temperatureHeatingSetpoint" in url:
            return _mock_json_response({"value": 21})
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert isinstance(result.zones, list)
    assert len(result.zones) == 1
    assert result.zones[0]["id"] == "/zones/zn1"

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_with_zones_and_devices() -> None:
    """K40 update with zones and devices populated."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001, PLR0911, PLR0912
        if "bulk" in url:
            return _k40_bulk_route(
                url,
                args,
                kwargs,
                overrides={
                    "/zones": {"references": [{"id": "/zones/zn1"}]},
                    "/devices": {"references": [{"id": "/devices/device1"}]},
                    "flameIndication": {"value": "ch"},
                    "indoor_h1": {"value": 43.5},
                },
            )
        if "zones" in url and "temperatureActual" in url:
            return _mock_json_response({"value": 23.5})
        if "zones" in url and "manualTemperatureHeating" in url:
            return _mock_json_response({"value": 21})
        if "devices" in url and "childLock" in url:
            return _mock_json_response({"value": "false"})
        if "devices" in url and "roomtemperature" in url:
            return _mock_json_response({"value": 22.9, "unitOfMeasure": "C"})
        if "devices" in url and "actualHumidity" in url:
            return _mock_json_response({"value": 52, "unitOfMeasure": "%"})
        if "devices" in url and "sgtin" in url:
            return _mock_json_response({"value": "3014f711a00023a09859e54f"})
        if "devices" in url and url.endswith("/type"):
            return _mock_json_response({"value": "THIW_230"})
        if "devices" in url and url.endswith("/signal"):
            return _mock_json_response({"value": -57})
        if "devices" in url and "rfConnectionStatus" in url:
            return _mock_json_response({"value": "ONLINE"})
        if "devices" in url and "battery" in url:
            return _mock_json_response({"value": "NO_BAT"})
        if "devices" in url and "zoneId" in url:
            return _mock_json_response({"value": 1})
        if "devices" in url and "assignedHC" in url:
            return _mock_json_response({"value": "hc1"})
        if "devices" in url and "operationMode" in url:
            return _mock_json_response({})
        if "devices" in url and "currentRoomSetpoint" in url:
            return _mock_json_response({})
        if "energy/historyEntries" in url:
            return _mock_json_response({"value": 1})
        if "energy/historyHourly" in url:
            return _mock_json_response({"value": []})
        if "energy/history" in url:
            return _mock_json_response({"value": []})
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert isinstance(result.zones, list)
    assert len(result.zones) == 1
    assert result.zones[0]["temperatureActual"] == {"value": 23.5}
    assert result.zones[0]["manualTemperatureHeating"] == {"value": 21}
    assert isinstance(result.devices, list)
    assert len(result.devices) == 1
    assert result.devices[0]["childLock"] == {"value": "false"}
    assert result.devices[0]["roomtemperature"] == {
        "value": 22.9,
        "unitOfMeasure": "C",
    }
    assert result.devices[0]["actualHumidity"] == {
        "value": 52,
        "unitOfMeasure": "%",
    }
    assert result.devices[0]["sgtin"] == {"value": "3014f711a00023a09859e54f"}
    assert result.devices[0]["type"] == {"value": "THIW_230"}
    assert result.devices[0]["signal"] == {"value": -57}
    assert result.devices[0]["rfConnectionStatus"] == {"value": "ONLINE"}
    assert result.devices[0]["battery"] == {"value": "NO_BAT"}
    assert result.devices[0]["zoneId"] == {"value": 1}
    assert result.devices[0]["assignedHC"] == {"value": "hc1"}
    assert result.devices[0]["operationMode"] == {}
    assert result.devices[0]["currentRoomSetpoint"] == {}
    assert result.flame_indication == {"value": "ch"}
    assert result.energy_history == {"value": []}
    assert result.indoor_humidity == {"value": 43.5}

    await session.close()


@pytest.mark.asyncio
async def test_k40_device_property_getters() -> None:
    """Test individual device property getter methods."""
    session = ClientSession()
    k40 = _make_k40(session)

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response({"value": 22.9, "unitOfMeasure": "C"})
        ),
    ):
        result = await k40.async_get_device_room_temp(DEVICE_ID, "device11")
        assert result == {"value": 22.9, "unitOfMeasure": "C"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response({"value": 52, "unitOfMeasure": "%"})
        ),
    ):
        result = await k40.async_get_device_humidity(DEVICE_ID, "device11")
        assert result == {"value": 52, "unitOfMeasure": "%"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response({"value": "3014f711a00023a09859e54f"})
        ),
    ):
        result = await k40.async_get_device_sgtin(DEVICE_ID, "device11")
        assert result == {"value": "3014f711a00023a09859e54f"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "ONLINE"})),
    ):
        result = await k40.async_get_device_rf_status(DEVICE_ID, "device11")
        assert result == {"value": "ONLINE"}

    with patch.object(
        k40,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "hc1"})),
    ):
        result = await k40.async_get_device_assigned_hc(DEVICE_ID, "device11")
        assert result == {"value": "hc1"}

    await session.close()


# ===========================================================================
# HomeComWddw2
# ===========================================================================


def _make_wddw2(session):  # noqa: ANN001, ANN202
    return HomeComWddw2(session, _make_options(), DEVICE_ID, auth_provider=False)


@pytest.mark.asyncio
async def test_wddw2_async_update_with_dhw() -> None:
    """Full wddw2 update with dhw circuits and regex matching."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001, PLR0911
        if "notifications" in url:
            return _mock_json_response({"values": [{"code": "warn"}]})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response(
                {
                    "references": [{"id": "/dhwCircuits/dhw1"}],
                }
            )
        if "dhwCircuits" in url and "operationMode" in url:
            return _mock_json_response(
                {"value": "auto", "allowedValues": ["off", "manual", "auto"]}
            )
        if "dhwCircuits" in url and "airBoxTemperature" in url:
            return _mock_json_response({"value": 28})
        if "dhwCircuits" in url and "fanSpeed" in url:
            return _mock_json_response({"value": 1200})
        if "dhwCircuits" in url and "inletTemperature" in url:
            return _mock_json_response({"value": 15})
        if "dhwCircuits" in url and "outletTemperature" in url:
            return _mock_json_response({"value": 45})
        if "dhwCircuits" in url and "waterFlow" in url:
            return _mock_json_response({"value": 5.2})
        if "numberOfStarts" in url:
            return _mock_json_response({"value": 200})
        if "dhwCircuits" in url and "manualsetpoint" in url:
            return _mock_json_response({"value": 50})
        if "dhwCircuits" in url and "temperatureLevels" in url:
            return _mock_json_response({"value": 55})
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert result.notifications == [{"code": "warn"}]
    assert isinstance(result.dhw_circuits, list)
    assert len(result.dhw_circuits) == 1
    ref = result.dhw_circuits[0]
    assert ref["operationMode"]["value"] == "auto"
    assert ref["airBoxTemperature"] == {"value": 28}
    # tempLevel should have 'manual' and 'auto' (not 'off')
    assert "manual" in ref["tempLevel"]
    assert "auto" in ref["tempLevel"]
    assert "off" not in ref["tempLevel"]

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_async_update_non_matching_dhw_id() -> None:
    r"""DHW ID that doesn't match regex dhw\\d is skipped."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response(
                {
                    "references": [{"id": "/dhwCircuits/dhw_extra_thing"}],
                }
            )
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    # The reference is still there but was not enriched
    assert isinstance(result.dhw_circuits, list)
    assert len(result.dhw_circuits) == 1
    assert "operationMode" not in result.dhw_circuits[0]

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_async_update_empty_references() -> None:
    """Empty references - references set to empty dict."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response({"references": []})
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    assert result.dhw_circuits == {}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_dhw_temp_level_manual() -> None:
    """level='manual' uses the manual endpoint."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(
        wddw2,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 50})),
    ) as mock_req:
        result = await wddw2.async_get_dhw_temp_level(DEVICE_ID, "dhw1", "manual")
        assert result == {"value": 50}
        assert "manualsetpoint" in mock_req.call_args[0][1]

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_dhw_temp_level_other() -> None:
    """Level != 'manual' uses the normal temperatureLevels endpoint."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(
        wddw2,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 60})),
    ) as mock_req:
        result = await wddw2.async_get_dhw_temp_level(DEVICE_ID, "dhw1", "high")
        assert result == {"value": 60}
        assert "temperatureLevels/high" in mock_req.call_args[0][1]

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_set_dhw_temp_level() -> None:
    """Test WDDW2 set DHW temperature level rounds value."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(wddw2, "_async_http_request", new=AsyncMock()) as mock_req:
        await wddw2.async_set_dhw_temp_level(DEVICE_ID, "dhw1", "manual", 50.56)
        assert mock_req.call_args[0][2] == {"value": 50.6}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_sensor_getters() -> None:
    """Test all wddw2 sensor getter methods."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    for method_name in (
        "async_get_dhw_airbox_temp",
        "async_get_dhw_fan_speed",
        "async_get_dhw_inlet_temp",
        "async_get_dhw_outlet_temp",
        "async_get_dhw_water_flow",
    ):
        with patch.object(
            wddw2,
            "_async_http_request",
            new=AsyncMock(return_value=_mock_json_response({"value": 42})),
        ):
            result = await getattr(wddw2, method_name)(DEVICE_ID, "dhw1")
            assert result == {"value": 42}, f"{method_name} failed"

    with patch.object(
        wddw2,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": 100})),
    ):
        result = await wddw2.async_get_hs_starts(DEVICE_ID)
        assert result == {"value": 100}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_dhw_operation_mode_put() -> None:
    """Test WDDW2 DHW operation mode put."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(wddw2, "_async_http_request", new=AsyncMock()) as mock_req:
        await wddw2.async_put_dhw_operation_mode(DEVICE_ID, "dhw1", "manual")
        assert mock_req.call_args[0][2] == {"value": "manual"}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_dhw_safety_temperature_get() -> None:
    """WDDW2 safety temperature getter hits the dhw circuit endpoint."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(
        wddw2,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "on"})),
    ) as mock_req:
        result = await wddw2.async_get_dhw_safety_temperature(DEVICE_ID, "dhw1")
        assert result == {"value": "on"}
        assert mock_req.call_args[0][1].endswith("/dhwCircuits/dhw1/safetyTemperature")

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_dhw_safety_temperature_put() -> None:
    """WDDW2 safety temperature setter PUTs the requested value."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(wddw2, "_async_http_request", new=AsyncMock()) as mock_req:
        await wddw2.async_put_dhw_safety_temperature(DEVICE_ID, "dhw1", "off")
        assert mock_req.call_args[0][0] == "put"
        assert mock_req.call_args[0][1].endswith("/dhwCircuits/dhw1/safetyTemperature")
        assert mock_req.call_args[0][2] == {"value": "off"}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_holiday_mode_get() -> None:
    """WDDW2 holiday mode getter hits the system endpoint."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(
        wddw2,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "on"})),
    ) as mock_req:
        result = await wddw2.async_get_holiday_mode(DEVICE_ID)
        assert result == {"value": "on"}
        assert mock_req.call_args[0][1].endswith("/resource/system/holidayMode")

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_holiday_mode_put() -> None:
    """WDDW2 holiday mode setter PUTs the requested value."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    with patch.object(wddw2, "_async_http_request", new=AsyncMock()) as mock_req:
        await wddw2.async_put_holiday_mode(DEVICE_ID, "on")
        assert mock_req.call_args[0][0] == "put"
        assert mock_req.call_args[0][1].endswith("/resource/system/holidayMode")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_async_update_populates_safety_and_holiday() -> None:
    """async_update enriches the circuit with safety temp and system holiday mode."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response({"references": [{"id": "/dhwCircuits/dhw1"}]})
        if "dhwCircuits" in url and "operationMode" in url:
            return _mock_json_response(
                {"value": "auto", "allowedValues": ["off", "manual"]}
            )
        if "safetyTemperature" in url:
            return _mock_json_response({"value": "on"})
        if url.endswith("/resource/system/holidayMode"):
            return _mock_json_response({"value": "off"})
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    assert result.holiday_mode == {"value": "off"}
    assert result.dhw_circuits[0]["safetyTemperature"] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_async_update_readonly_templevel_fallback() -> None:
    """Read-only device with no allowedValues falls back to manual/bath levels."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response({"references": [{"id": "/dhwCircuits/dhw1"}]})
        if "dhwCircuits" in url and "operationMode" in url:
            # Read-only TR4001: no allowedValues.
            return _mock_json_response({"value": "eco", "allowedValues": []})
        if "manualsetpoint" in url:
            return _mock_json_response({"value": 48})
        if "temperatureLevels/bath" in url:
            return _mock_json_response({"value": 52})
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    temp_level = result.dhw_circuits[0]["tempLevel"]
    assert temp_level["manual"] == {"value": 48}
    assert temp_level["bath"] == {"value": 52}

    await session.close()


# ===========================================================================
# HomeComCommodule (wallbox / EV charger)
# ===========================================================================


def _make_commodule(session):  # noqa: ANN001, ANN202
    return HomeComCommodule(session, _make_options(), DEVICE_ID, auth_provider=False)


@pytest.mark.asyncio
async def test_commodule_async_update() -> None:
    """Full commodule update with charge points and regex matching."""
    session = ClientSession()
    cm = _make_commodule(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001, PLR0911, PLR0912
        if "notifications" in url:
            return _mock_json_response({"values": [{"code": "info"}]})
        if "eth0/state" in url:
            return _mock_json_response({"value": "connected"})
        if "wifi/state" in url:
            return _mock_json_response({"value": "disconnected"})
        if url.endswith("/resource/rest/v1"):
            return _mock_json_response({"references": [{"id": "/rest/v1/cp0"}]})
        if "/cp0/conf/price" in url:
            return _mock_json_response({"value": 0.29})
        if "/cp0/conf/locked" in url:
            return _mock_json_response({"value": "off"})
        if "/cp0/conf/auth" in url:
            return _mock_json_response({"value": "on"})
        if "/cp0/conf/rfid/secure" in url:
            return _mock_json_response({"value": "off"})
        if "/cp0/conf/chargingStrategy" in url:
            return _mock_json_response(
                {"value": "default", "allowedValues": ["default", "solar-eco"]}
            )
        if "/cp0/conf" in url:
            return _mock_json_response({"maxCurrent": 32})
        if "/cp0/info" in url:
            return _mock_json_response({"product": "Power Charge 7000i"})
        if "/cp0/telemetry" in url:
            return _mock_json_response({"wbState": "Available", "actualPower": 0})
        if "/cp0/chargelog" in url:
            return _mock_json_response({"sessions": []})
        return _mock_json_response({})

    with patch.object(cm, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await cm.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert result.notifications == [{"code": "info"}]
    assert result.eth0_state == {"value": "connected"}
    assert result.wifi_state == {"value": "disconnected"}
    assert isinstance(result.charge_points, list)
    assert len(result.charge_points) == 1
    ref = result.charge_points[0]
    assert ref["conf"] == {"maxCurrent": 32}
    assert ref["info"] == {"product": "Power Charge 7000i"}
    assert ref["telemetry"] == {"wbState": "Available", "actualPower": 0}
    assert ref["chargelog"] == {"sessions": []}
    assert ref["price"] == {"value": 0.29}
    assert ref["locked"] == {"value": "off"}
    assert ref["auth"] == {"value": "on"}
    assert ref["rfidSecure"] == {"value": "off"}
    assert ref["chargingStrategy"] == {
        "value": "default",
        "allowedValues": ["default", "solar-eco"],
    }

    await session.close()


@pytest.mark.asyncio
async def test_commodule_async_update_no_references() -> None:
    """Empty references - references set to empty dict."""
    session = ClientSession()
    cm = _make_commodule(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if "eth0/state" in url:
            return _mock_json_response({"value": "disconnected"})
        if url.endswith("/resource/rest/v1"):
            return _mock_json_response({"references": []})
        return _mock_json_response({})

    with patch.object(cm, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await cm.async_update(DEVICE_ID)

    assert result.charge_points == {}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_cp_conf() -> None:
    """Test commodule get charge point config."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"maxCurrent": 32})),
    ):
        result = await cm.async_get_cp_conf(DEVICE_ID, "cp0")
        assert result == {"maxCurrent": 32}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_cp_telemetry() -> None:
    """Test commodule get charge point telemetry."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response(
                {"wbState": "Charging", "actualPower": 7.4}
            )
        ),
    ):
        result = await cm.async_get_cp_telemetry(DEVICE_ID, "cp0")
        assert result == {"wbState": "Charging", "actualPower": 7.4}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_cp_chargelog() -> None:
    """Test commodule get charge point charge log."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"sessions": [{"energy": 10}]})),
    ):
        result = await cm.async_get_cp_chargelog(DEVICE_ID, "cp0")
        assert result == {"sessions": [{"energy": 10}]}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_cp_info() -> None:
    """Test commodule get charge point info."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response({"product": "Power Charge 7000i"})
        ),
    ):
        result = await cm.async_get_cp_info(DEVICE_ID, "cp0")
        assert result == {"product": "Power Charge 7000i"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_eth0_state() -> None:
    """Test commodule get ethernet state."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "connected"})),
    ):
        result = await cm.async_get_eth0_state(DEVICE_ID)
        assert result == {"value": "connected"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_wifi_state() -> None:
    """Test commodule get wifi state."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({"value": "disconnected"})),
    ):
        result = await cm.async_get_wifi_state(DEVICE_ID)
        assert result == {"value": "disconnected"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_put_conf_price() -> None:
    """Test commodule set electricity price."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(cm, "_async_http_request", new=AsyncMock()) as mock_req:
        await cm.async_put_cp_conf_price(DEVICE_ID, "cp0", 0.293)
        assert mock_req.call_args[0][2] == {"value": 0.29}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_put_conf_locked() -> None:
    """Test commodule set lock state."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(cm, "_async_http_request", new=AsyncMock()) as mock_req:
        await cm.async_put_cp_conf_locked(DEVICE_ID, "cp0", "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_put_conf_auth() -> None:
    """Test commodule set auth setting."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(cm, "_async_http_request", new=AsyncMock()) as mock_req:
        await cm.async_put_cp_conf_auth(DEVICE_ID, "cp0", "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_put_conf_rfid_secure() -> None:
    """Test commodule set RFID security."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(cm, "_async_http_request", new=AsyncMock()) as mock_req:
        await cm.async_put_cp_conf_rfid_secure(DEVICE_ID, "cp0", "on")
        assert mock_req.call_args[0][2] == {"value": "on"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_get_cp_conf_charging_strategy() -> None:
    """Test commodule get charging strategy."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(
            return_value=_mock_json_response(
                {"value": "default", "allowedValues": ["default", "solar-eco"]}
            )
        ),
    ):
        result = await cm.async_get_cp_conf_charging_strategy(DEVICE_ID, "cp0")
        assert result == {
            "value": "default",
            "allowedValues": ["default", "solar-eco"],
        }

    await session.close()


@pytest.mark.asyncio
async def test_commodule_put_conf_charging_strategy() -> None:
    """Test commodule set charging strategy."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(cm, "_async_http_request", new=AsyncMock()) as mock_req:
        await cm.async_put_cp_conf_charging_strategy(DEVICE_ID, "cp0", "solar-eco")
        assert mock_req.call_args[0][2] == {"value": "solar-eco"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_cp_start_charging() -> None:
    """Test start charging command."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({})),
    ) as mock_req:
        await cm.async_cp_start_charging(DEVICE_ID, "cp0", "MyWallbox")
        assert mock_req.call_count == 1
        assert "/cmd/start" in mock_req.call_args_list[0][0][1]
        assert mock_req.call_args_list[0][0][2] == {"name": "MyWallbox"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_cp_pause_charging() -> None:
    """Test pause charging command."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({})),
    ) as mock_req:
        await cm.async_cp_pause_charging(DEVICE_ID, "cp0", "MyWallbox")
        assert mock_req.call_count == 1
        assert "/cmd/pause" in mock_req.call_args_list[0][0][1]
        assert mock_req.call_args_list[0][0][2] == {"name": "MyWallbox"}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_cp_set_limit() -> None:
    """Test set charging limit command."""
    session = ClientSession()
    cm = _make_commodule(session)

    with patch.object(
        cm,
        "_async_http_request",
        new=AsyncMock(return_value=_mock_json_response({})),
    ) as mock_req:
        await cm.async_cp_set_limit(DEVICE_ID, "cp0", 16)
        assert mock_req.call_count == 1
        assert "/cmd/limit" in mock_req.call_args_list[0][0][1]
        assert mock_req.call_args_list[0][0][2] == {"limit": 16}

    await session.close()


# ===========================================================================
# Brand selection (Bosch / Buderus)
# ===========================================================================


@pytest.mark.asyncio
async def test_brand_default_is_bosch() -> None:
    """Default brand selects Bosch OAuth params."""
    session = ClientSession()
    options = _make_options()
    bhc = HomeComAlt(session, options, auth_provider=True)
    assert bhc._oauth_params is OAUTH_PARAMS
    await session.close()


@pytest.mark.asyncio
async def test_brand_buderus_selects_buderus_oauth_params() -> None:
    """brand='buderus' selects Buderus OAuth params."""
    session = ClientSession()
    options = _make_options(brand="buderus")
    bhc = HomeComAlt(session, options, auth_provider=True)
    assert bhc._oauth_params is OAUTH_PARAMS_BUDERUS
    await session.close()


@pytest.mark.asyncio
async def test_validate_auth_uses_buderus_params() -> None:
    """validate_auth encodes Buderus redirect_uri when brand='buderus'."""
    session = ClientSession()
    options = ConnectionOptions(code="test_code", brand="buderus")
    homecom = HomeComAlt(session, options, auth_provider=True)

    with patch.object(homecom, "_async_http_request", new=AsyncMock()) as mock_request:
        mock_response = AsyncMock()
        mock_response.json = AsyncMock(
            return_value={
                "access_token": "test_token",
                "refresh_token": "refresh_token",
            }
        )
        mock_request.return_value = mock_response

        await homecom.validate_auth("auth_code", "code_verifier")
        call_data = mock_request.call_args[0][2]
        assert "com.buderus.tt.dashtt" in call_data
        assert "com.bosch.tt.dashtt" not in call_data

    await session.close()


@pytest.mark.asyncio
async def test_get_token_refresh_uses_instance_params() -> None:
    """get_token refresh path uses instance _oauth_refresh_params."""
    session = ClientSession()
    options = _make_options(brand="buderus")
    bhc = HomeComAlt(session, options, auth_provider=True)

    mock_resp = _mock_json_response(
        {
            "access_token": "new_access",
            "refresh_token": "new_refresh",
        }
    )

    with (
        patch.object(bhc, "check_jwt", return_value=False),
        patch.object(bhc, "_async_http_request", new=AsyncMock(return_value=mock_resp)),
    ):
        result = await bhc.get_token()
        assert result is True
        assert bhc.token == "new_access"
        assert bhc.refresh_token == "new_refresh"

    await session.close()


@pytest.mark.asyncio
async def test_connection_options_brand_default() -> None:
    """ConnectionOptions defaults brand to 'bosch'."""
    opts = ConnectionOptions()
    assert opts.brand == "bosch"


# ===========================================================================
# Resilient API error handling
# ===========================================================================


@pytest.mark.asyncio
async def test_async_http_request_bad_gateway_returns_empty_dict() -> None:
    """Test that HTTP 502 returns empty dict (transient gateway error)."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.BAD_GATEWAY
        )
        response = await bhc._async_http_request("get", "http://test.com/api")
        assert response == {}

    await session.close()


@pytest.mark.asyncio
async def test_async_http_request_gateway_timeout_returns_empty_dict() -> None:
    """Test that HTTP 504 returns empty dict (transient gateway timeout)."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.GATEWAY_TIMEOUT
        )
        response = await bhc._async_http_request("get", "http://test.com/api")
        assert response == {}

    await session.close()


@pytest.mark.asyncio
async def test_to_data_content_type_error_returns_none() -> None:
    """ContentTypeError from json() → None (not a crash)."""
    resp = AsyncMock()
    resp.json = AsyncMock(
        side_effect=ContentTypeError(MagicMock(), (), message="text/html")
    )
    resp.__bool__ = lambda self: True  # noqa: ARG005
    result = await HomeComAlt._to_data(resp)
    assert result is None


_RAC_BULK_PATHS = (
    "/notifications",
    "/airConditioning/standardFunctions",
    "/airConditioning/advancedFunctions",
    "/airConditioning/switchPrograms/list",
)


def _rac_bulk_response(statuses):  # noqa: ANN001, ANN202
    """Build a RAC bulk reply with a gateway status per resource path."""
    return _mock_json_response(
        [
            {
                "gatewayId": DEVICE_ID,
                "resourcePaths": [
                    {
                        "resourcePath": path,
                        "serverStatus": 200,
                        "gatewayResponse": {
                            "status": statuses.get(path, 200),
                            "payload": {"references": [{"id": path}], "values": []},
                        },
                    }
                    for path in _RAC_BULK_PATHS
                ],
            }
        ]
    )


@pytest.mark.asyncio
async def test_rac_async_update_none_endpoints() -> None:
    """RAC async_update raises when the bulk request returns nothing at all."""
    session = ClientSession()
    rac = _make_rac(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _mock_json_response(None)
        return _mock_json_response({})

    with (
        patch.object(rac, "_async_http_request", new=AsyncMock(side_effect=route)),
        pytest.raises(NotRespondingError, match="returned no data"),
    ):
        await rac.async_update(DEVICE_ID)

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_update_all_endpoints_406() -> None:
    """An unreachable unit is an error, not an empty device (hass#180)."""
    session = ClientSession()
    rac = _make_rac(session)
    bulk = _rac_bulk_response(dict.fromkeys(_RAC_BULK_PATHS, 406))

    with (
        patch.object(rac, "_async_http_request", new=AsyncMock(return_value=bulk)),
        pytest.raises(NotRespondingError, match="standardFunctions returned 406"),
    ):
        await rac.async_update(DEVICE_ID)

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_update_optional_endpoints_406() -> None:
    """Only standardFunctions is required; the other endpoints stay optional."""
    session = ClientSession()
    rac = _make_rac(session)
    bulk = _rac_bulk_response(
        {
            path: 406
            for path in _RAC_BULK_PATHS
            if path != "/airConditioning/standardFunctions"
        }
    )

    with patch.object(rac, "_async_http_request", new=AsyncMock(return_value=bulk)):
        result = await rac.async_update(DEVICE_ID)

    assert result.stardard_functions == [{"id": "/airConditioning/standardFunctions"}]
    assert result.advanced_functions == []
    assert result.switch_programs == []
    assert result.notifications == []

    await session.close()


@pytest.mark.asyncio
async def test_rac_async_update_recovers_after_406() -> None:
    """A later good poll returns data and forgets the recorded status."""
    session = ClientSession()
    rac = _make_rac(session)
    replies = [
        _rac_bulk_response(dict.fromkeys(_RAC_BULK_PATHS, 406)),
        _rac_bulk_response({}),
    ]

    with patch.object(rac, "_async_http_request", new=AsyncMock(side_effect=replies)):
        with pytest.raises(NotRespondingError):
            await rac.async_update(DEVICE_ID)
        result = await rac.async_update(DEVICE_ID)

    assert result.stardard_functions == [{"id": "/airConditioning/standardFunctions"}]
    assert rac._last_endpoint_status == {}

    await session.close()


@pytest.mark.asyncio
async def test_k40_async_update_none_dhw_and_hc() -> None:
    """K40 async_update completes when DHW and HC return None."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001, PLR0911
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response(None)
        if url.endswith("/resource/heatingCircuits"):
            return _mock_json_response(None)
        if "ventilation" in url:
            return _mock_json_response({"references": []})
        if url.endswith("/resource/zones"):
            return _mock_json_response({"references": []})
        if url.endswith("/resource/devices"):
            return _mock_json_response({"references": []})
        if "bulk" in url:
            return _mock_json_response(
                [{"resourcePaths": [{"gatewayResponse": {"payload": {"value": 0}}}]}]
            )
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.dhw_circuits == {}
    assert result.heating_circuits == {}

    await session.close()


@pytest.mark.asyncio
async def test_wddw2_async_update_none_dhw() -> None:
    """Wddw2 async_update completes when async_get_dhw returns None."""
    session = ClientSession()
    wddw2 = _make_wddw2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if url.endswith("/resource/dhwCircuits"):
            return _mock_json_response(None)
        return _mock_json_response({})

    with patch.object(wddw2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await wddw2.async_update(DEVICE_ID)

    assert result.dhw_circuits == {}

    await session.close()


@pytest.mark.asyncio
async def test_commodule_async_update_none_charge_points() -> None:
    """Commodule async_update completes when async_get_charge_points returns None."""
    session = ClientSession()
    cm = _make_commodule(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "notifications" in url:
            return _mock_json_response({"values": []})
        if "eth0/state" in url:
            return _mock_json_response({"value": "disconnected"})
        if url.endswith("/resource/rest/v1"):
            return _mock_json_response(None)
        return _mock_json_response({})

    with patch.object(cm, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await cm.async_update(DEVICE_ID)

    assert result.charge_points == {}

    await session.close()


# ===========================================================================
# 429 Rate Limit Handling
# ===========================================================================


@pytest.mark.asyncio
async def test_async_http_request_429_raises_not_responding_error() -> None:
    """Test that HTTP 429 Too Many Requests raises NotRespondingError."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.TOO_MANY_REQUESTS
        )
        with pytest.raises(NotRespondingError):
            await bhc._async_http_request("get", "http://test.com/endpoint")

    await session.close()


# ===========================================================================
# 404 Not-Found Cache
# ===========================================================================


@pytest.mark.asyncio
async def test_not_found_cache_skips_subsequent_get_requests() -> None:
    """Test that a 404 GET is cached and subsequent calls skip the HTTP request."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)
    url = "http://test.com/resource/ventilation"

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.NOT_FOUND
        )
        # First call — hits the API, gets 404, caches it
        response = await bhc._async_http_request("get", url)
        assert response == {}
        assert mock_request.call_count == 1

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        # Second call — served from cache, no HTTP request
        response = await bhc._async_http_request("get", url)
        assert response == {}
        mock_request.assert_not_called()

    await session.close()


@pytest.mark.asyncio
async def test_not_found_cache_does_not_cache_post_requests() -> None:
    """Test that POST requests returning 404 are not cached."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)
    url = "http://test.com/resource/some-action"

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.NOT_FOUND
        )
        response = await bhc._async_http_request("post", url)
        assert response == {}

    assert url not in bhc._not_found_cache

    await session.close()


@pytest.mark.asyncio
async def test_not_found_cache_is_per_instance() -> None:
    """Test that each client instance has its own 404 cache."""
    session = ClientSession()
    options = _make_options()
    bhc_a = await HomeComAlt.create(session, options, auth_provider=True)
    bhc_b = await HomeComAlt.create(session, options, auth_provider=True)
    url = "http://test.com/resource/ventilation"

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.NOT_FOUND
        )
        await bhc_a._async_http_request("get", url)

    assert url in bhc_a._not_found_cache
    assert url not in bhc_b._not_found_cache

    await session.close()


# ===========================================================================
# Bug fix: 429 raises NotRespondingError
# ===========================================================================


@pytest.mark.asyncio
async def test_async_http_request_429_raises_not_responding() -> None:
    """Test that HTTP 429 raises NotRespondingError instead of returning {}."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.TOO_MANY_REQUESTS
        )
        with pytest.raises(NotRespondingError):
            await bhc._async_http_request("get", "http://test.com")

    await session.close()


# ===========================================================================
# Bug fix: 404 cache TTL
# ===========================================================================


@pytest.mark.asyncio
async def test_not_found_cache_expires_after_ttl() -> None:
    """Test that a cached 404 entry expires after TTL and the request is retried."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)
    url = "http://test.com/resource/firmware"

    # Simulate an expired cache entry (older than 24 hours)
    bhc._not_found_cache[url] = time.monotonic() - 90000

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_response = _mock_json_response({"value": "1.0"})
        mock_request.return_value = mock_response

        resp = await bhc._async_http_request("get", url)
        assert resp.status == HTTPStatus.OK
        mock_request.assert_called_once()

    # Expired entry should have been removed
    assert url not in bhc._not_found_cache

    await session.close()


@pytest.mark.asyncio
async def test_not_found_cache_active_within_ttl() -> None:
    """Test that a cached 404 entry is still active within TTL."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)
    url = "http://test.com/resource/firmware"

    # Simulate a fresh cache entry
    bhc._not_found_cache[url] = time.monotonic()

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        resp = await bhc._async_http_request("get", url)
        assert resp == {}
        mock_request.assert_not_called()

    await session.close()


# ===========================================================================
# Bug fix: async_get_firmware calls get_token
# ===========================================================================


@pytest.mark.asyncio
async def test_async_get_firmware_calls_get_token() -> None:
    """Test that async_get_firmware calls get_token before making the request."""
    session = ClientSession()
    options = _make_options()
    bhc = await HomeComAlt.create(session, options, auth_provider=True)

    with (
        patch.object(bhc, "get_token", new=AsyncMock()) as mock_get_token,
        patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(return_value=_mock_json_response({"value": "1.0"})),
        ),
    ):
        await bhc.async_get_firmware("device-123")
        mock_get_token.assert_awaited_once()


# ===========================================================================
# HomeComIcom — minimal smoke tests
# ===========================================================================


def _make_icom(session):  # noqa: ANN001, ANN202
    return HomeComIcom(session, _make_options(), DEVICE_ID, auth_provider=False)


@pytest.mark.asyncio
async def test_icom_async_update_returns_bhcdeviceicom() -> None:
    """Icom update returns a BHCDeviceIcom with expected populated fields."""
    session = ClientSession()
    icom = _make_icom(session)

    # Order matters: most-specific first. The route function returns on the
    # first matching needle, so listing endpoints (e.g. "/heatingCircuits")
    # must come AFTER per-circuit subpaths (e.g. ".../operationMode").
    icom_routes: list[tuple[str, dict[str, object]]] = [
        ("/heatSources/info", {"value": "ok"}),
        ("/heatSources/additionalHeater/operationMode", {"value": "auto"}),
        ("/system/silentMode/enabled", {"value": "off"}),
        ("/suWiThreshold", {"value": 17}),
        ("/heatCurveMin", {"value": 25}),
        ("/heatCurveMax", {"value": 45}),
        ("/heatSources/returnTemperature", {"value": 43.1, "unitOfMeasure": "C"}),
        ("/heatSources/numberOfStarts", {"value": 12668}),
        ("hs1/type", {"value": "heatpump"}),
        ("/system/healthStatus", {"value": "ok"}),
        ("/system/brand", {"value": "unknown"}),
        # Order matters — longer paths must precede their prefixes (e.g.
        # chargeDuration before charge).
        ("/dhwCircuits/dhw1/temperatureLevels/off", {"value": 10}),
        ("/dhwCircuits/dhw1/temperatureLevels/low", {"value": 40}),
        ("/dhwCircuits/dhw1/temperatureLevels/high", {"value": 60}),
        ("/dhwCircuits/dhw1/singleChargeSetpoint", {"value": 58}),
        ("/dhwCircuits/dhw1/chargeRemainingTime", {"value": 0}),
        ("/dhwCircuits/dhw1/chargeDuration", {"value": 120}),
        ("/dhwCircuits/dhw1/charge", {"value": "stop"}),
        ("/dhwCircuits/dhw1/currentTemperatureLevel", {"value": "high"}),
        ("/dhwCircuits/dhw1/operationMode", {"value": "high"}),
        ("/dhwCircuits/dhw1/actualTemp", {"value": 51.3, "unitOfMeasure": "C"}),
        ("/solarCircuits/sc1/collectorTemperature", {"value": 61.5}),
        ("/solarCircuits/sc1/solarYield", {"value": 123}),
        ("/system/holidayModes/hm1/dhwMode", {"value": "off"}),
        ("/system/holidayModes/hm1/hcMode", {"value": "off"}),
        ("/system/holidayModes/hm1/fixTemperature", {"value": 18}),
        ("/system/holidayModes/hm1/startStop", {"value": "1970-01-01"}),
        (
            "/system/holidayModes",
            {"references": [{"id": "/system/holidayModes/hm1"}]},
        ),
        ("/system/info", {"value": "info"}),
        ("/system/bus", {"value": "EMS"}),
        ("/temperatureLevels/comfort2", {"value": 20}),
        ("/temperatureLevels/eco", {"value": 17}),
        ("/temperatureLevels", {"value": {}}),
        ("/switchPrograms/A", {"value": []}),
        ("/switchPrograms/B", {"value": []}),
        ("/activeSwitchProgram", {"value": "A"}),
        ("/switchProgramMode", {"value": "auto"}),
        ("/holidayMode/activated", {"value": "off"}),
        ("/cooling/roomTempSetpoint", {"value": 25}),
        ("/currentRoomSetpoint", {"value": 21}),
        ("/manualRoomSetpoint", {"value": 22}),
        ("/temporaryRoomSetpoint", {"value": 23}),
        ("/roomtemperature", {"value": 20.5}),
        ("/operationMode", {"value": "auto"}),
        ("/controlType", {"value": "outdoor"}),
        ("/currentSuWiMode", {"value": "winter"}),
        ("/suWiSwitchMode", {"value": "manual"}),
        ("/exhaustFanLevel", {"value": "min"}),
        (
            "/heatingCircuits",
            {"references": [{"id": "/heatingCircuits/hc1"}]},
        ),
        ("/dhwCircuits", {"references": [{"id": "/dhwCircuits/dhw1"}]}),
        ("/solarCircuits", {"references": [{"id": "/solarCircuits/sc1"}]}),
        ("/ventilation", {"references": [{"id": "/ventilation/zone1"}]}),
    ]

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202
                if "notifications" in path:
                    return {"values": []}
                for needle, payload in icom_routes:
                    if needle in path:
                        return payload
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        if url.endswith("/resource/gateway/versionFirmware"):
            return _mock_json_response({"value": "1.0"})
        for needle, payload in icom_routes:
            if needle in url:
                return _mock_json_response(payload)
        return _mock_json_response({})

    with patch.object(icom, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await icom.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert isinstance(result.heating_circuits, list)
    assert len(result.heating_circuits) == 1
    assert result.heating_circuits[0]["operationMode"] == {"value": "auto"}
    assert result.heating_circuits[0]["suWiThreshold"] == {"value": 17}
    assert result.heating_circuits[0]["heatCurveMin"] == {"value": 25}
    assert result.heating_circuits[0]["heatCurveMax"] == {"value": 45}
    assert result.additional_heater == {"value": "auto"}
    assert result.silent_mode == {"value": "off"}
    assert result.dhw_circuits[0]["holidayActivated"] == {"value": "off"}
    # Solar circuits are populated like on a K40, not just listed.
    solar = result.solar_circuits[0]
    assert solar["id"] == "/solarCircuits/sc1"
    assert solar["collectorTemperature"] == {"value": 61.5}
    assert solar["solarYield"] == {"value": 123}
    assert "dhwTankTemperature" in solar
    assert result.ventilation[0]["exhaustFanLevel"] == {"value": "min"}
    assert result.ventilation[0]["operationMode"] == {"value": "auto"}
    assert result.holiday_mode[0]["fixTemperature"] == {"value": 18}
    assert result.system_info == {"value": "info"}
    assert result.system_bus == {"value": "EMS"}
    assert result.health_status == {"value": "ok"}
    assert result.brand == {"value": "unknown"}
    assert result.heat_sources["type"] == {"value": "heatpump"}
    assert result.heat_sources["info"] == {"value": "ok"}
    assert result.heat_sources["returnTemperature"]["value"] == 43.1
    assert result.heat_sources["numberOfStarts"] == {"value": 12668}
    dhw = result.dhw_circuits[0]
    assert dhw["operationMode"] == {"value": "high"}
    assert dhw["actualTemp"]["value"] == 51.3
    assert dhw["charge"] == {"value": "stop"}
    assert dhw["chargeDuration"] == {"value": 120}
    assert dhw["singleChargeSetpoint"] == {"value": 58}
    # The K40 key, so the component's shared DHW code reads the levels.
    assert dhw["tempLevel"] == {
        "off": {"value": 10},
        "low": {"value": 40},
        "high": {"value": 60},
    }
    assert "temperatureLevels" not in dhw

    await session.close()


# ===========================================================================
# HomeComRrc2 — minimal smoke tests
# ===========================================================================


def _make_rrc2(session):  # noqa: ANN001, ANN202
    return HomeComRrc2(session, _make_options(), DEVICE_ID, auth_provider=False)


# Energy history of a CT200 on a gas boiler, shapes as the K40 client reads.
_RRC2_DAILY = {
    "id": "/energy/history",
    "value": [{"d": "14-11-2026", "T": 7.0, "gCh": 41.2, "gHw": 6.8}],
}
_RRC2_HOURLY = {
    "id": "/energy/historyHourly",
    "value": [{"entries": [{"d": "14-11-2026", "h": 6, "gCh": 3.1, "gHw": 0.4}]}],
}


@pytest.mark.asyncio
async def test_rrc2_async_update_returns_bhcdevicerrc2() -> None:
    """Rrc2 update returns a BHCDeviceRrc2 with zones / hc / dhw populated."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)

    rrc2_substring_values: dict[str, object] = {
        "/resource/zones": {"references": [{"id": "/zones/zone1"}]},
        "/resource/heatingCircuits": {"references": [{"id": "/heatingCircuits/hc1"}]},
        "/resource/dhwCircuits": {"references": [{"id": "/dhwCircuits/dhw1"}]},
        "/zones/zone1/temperatureActual": {"value": 20.0},
        "/zones/zone1/temperatureHeatingSetpoint": {"value": 21.0},
        "/zones/zone1/manualTemperatureHeating": {"value": 21.5},
        "/zones/zone1/clockOverride/temperatureHeating": {"value": 0.0},
        "/zones/zone1/name": {"value": "Living"},
        "/zones/zone1/icon": {"value": "icon1"},
        "/heatingCircuits/hc1/supplyTemperatureSetpoint": {"value": 45.0},
        "/heatingCircuits/hc1/heatCurveMax": {"value": 75},
        "/heatingCircuits/hc1/heatCurveMin": {"value": 25},
        "/heatingCircuits/hc1/control": {"value": "weather"},
        "/dhwCircuits/dhw1/actualTemp": {"value": 50.0},
        "/dhwCircuits/dhw1/hotWaterSystem": {"value": "instant"},
        "/dhwCircuits/dhw1/operationMode": {"value": "Off"},
        "/resource/gateway/uuid": {"value": "abc-123"},
        "/resource/gateway/time/current": {"value": "2026-05-10T10:00:00Z"},
        "/resource/gateway/time/timeZone": {"value": "Europe/Berlin"},
        "/resource/gateway/wifi/rssi": {"value": -44},
        "/resource/system/location/coordinates": {"value": {"lat": 50, "lon": 7}},
        "/resource/system/awayMode/enabled": {"value": "false"},
        "/resource/heatSources/systemPressure": {"value": 1.8, "unitOfMeasure": "bar"},
    }

    needles = sorted(rrc2_substring_values.keys(), key=len, reverse=True)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])

            def _resolve(path):  # noqa: ANN001, ANN202
                # Prefix with /resource to match the lookup keys
                full = "/resource" + path if not path.startswith("/resource") else path
                for needle in needles:
                    if needle in full:
                        return rrc2_substring_values[needle]
                if "notifications" in path:
                    return {"values": []}
                return None

            return _mock_json_response(_build_bulk_response(resource_paths, _resolve))
        if url.endswith("/resource/gateway/versionFirmware"):
            return _mock_json_response({"value": "1.0"})
        if "energy/historyEntries" in url:
            return _mock_json_response({"value": 2})
        if "energy/historyHourly" in url:
            return _mock_json_response(_RRC2_HOURLY)
        if "energy/history?entry=1" in url:
            return _mock_json_response(_RRC2_DAILY)
        return _mock_json_response({})

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await rrc2.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    # bosch-homecom-hass#242: the energy history the K40 client reads.
    assert result.energy_history == _RRC2_DAILY
    assert result.hourly_energy_history == {
        **_RRC2_HOURLY,
        "value": [{"entries": _RRC2_HOURLY["value"][0]["entries"]}],
    }
    assert len(result.zones) == 1
    assert result.zones[0]["temperatureActual"] == {"value": 20.0}
    assert result.heat_sources["systemPressure"] == {
        "value": 1.8,
        "unitOfMeasure": "bar",
    }
    assert result.zones[0]["temperatureHeatingSetpoint"] == {"value": 21.0}
    assert result.zones[0]["manualTemperatureHeating"] == {"value": 21.5}
    assert result.zones[0]["clockOverrideTemperatureHeating"] == {"value": 0.0}
    assert result.zones[0]["name"] == {"value": "Living"}
    assert result.heating_circuits[0]["heatCurveMax"] == {"value": 75}
    assert result.heating_circuits[0]["control"] == {"value": "weather"}
    assert result.dhw_circuits[0]["actualTemp"] == {"value": 50.0}
    assert result.dhw_circuits[0]["hotWaterSystem"] == {"value": "instant"}
    assert result.dhw_circuits[0]["operationMode"] == {"value": "Off"}
    assert result.away_mode == {"value": "false"}
    assert result.gateway_info == {
        "uuid": {"value": "abc-123"},
        "time": {"value": "2026-05-10T10:00:00Z"},
        "timezone": {"value": "Europe/Berlin"},
        "wifiRssi": {"value": -44},
    }
    assert result.system_location == {"value": {"lat": 50, "lon": 7}}

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_without_energy_history() -> None:
    """A gateway that does not serve the energy history leaves both empty."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])
            return _mock_json_response(
                _build_bulk_response(resource_paths, lambda _path: None)
            )
        # What _async_http_request returns for a 404.
        return {}

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await rrc2.async_update(DEVICE_ID)

    assert result.energy_history is None
    assert result.hourly_energy_history is None

    await session.close()


def _refused(url, status):  # noqa: ANN001, ANN202
    """Build the ApiError _async_http_request raises for an unhandled status."""
    error = ApiError(f"Invalid response from url {url}: {status}")
    error.__cause__ = ClientResponseError(None, (), status=status)
    return error


@pytest.mark.asyncio
async def test_rrc2_energy_history_refused_with_412() -> None:
    """A CT200 that answers the energy history with 412 still updates (hass#245)."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            posted_data = args[0] if args else kwargs.get("data", [{}])
            resource_paths = posted_data[0].get("resourcePaths", [])
            return _mock_json_response(
                _build_bulk_response(resource_paths, lambda _path: None)
            )
        if "/energy/" in url:
            raise _refused(url, HTTPStatus.PRECONDITION_FAILED.value)
        return _mock_json_response({})

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await rrc2.async_update(DEVICE_ID)

    assert result.device == DEVICE_ID
    assert result.energy_history is None
    assert result.hourly_energy_history is None
    # The refused reads are remembered, so the next poll skips them.
    assert any("historyHourly" in url for url in rrc2._not_found_cache)
    assert any("historyEntries" in url for url in rrc2._not_found_cache)

    await session.close()


@pytest.mark.asyncio
async def test_k40_energy_history_refused_with_412() -> None:
    """The K40 update survives the energy endpoints answering 412."""
    session = ClientSession()
    k40 = _make_k40(session)

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" in url:
            return _k40_bulk_route(url, args, kwargs)
        if "/energy/" in url:
            raise _refused(url, HTTPStatus.PRECONDITION_FAILED.value)
        return _mock_json_response({})

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_update(DEVICE_ID)

    assert result.energy_history is None
    assert result.hourly_energy_history is None
    assert result.energy_gas_unit is None

    await session.close()


@pytest.mark.asyncio
async def test_energy_history_hourly_keeps_pages_before_a_refusal() -> None:
    """A refused later page keeps the hourly entries already read."""
    session = ClientSession()
    k40 = _make_k40(session)
    first = {
        "id": "/energy/historyHourly",
        "value": [{"entries": [{"h": 6, "gCh": 3.1}], "next": 2}],
    }

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if url.endswith("?next=2"):
            raise _refused(url, HTTPStatus.PRECONDITION_FAILED.value)
        return _mock_json_response(first)

    with patch.object(k40, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await k40.async_get_energy_history_hourly(DEVICE_ID)

    assert result == {**first, "value": [{"entries": [{"h": 6, "gCh": 3.1}]}]}

    await session.close()


@pytest.mark.asyncio
async def test_get_optional_412_is_cached() -> None:
    """A 4xx on an optional read returns {} and is not requested again."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.PRECONDITION_FAILED
        )
        assert await bhc._async_get_optional("http://test.com/x") == {}
        assert await bhc._async_get_optional("http://test.com/x") == {}
        assert mock_request.call_count == 1

    await session.close()


@pytest.mark.asyncio
async def test_get_optional_500_is_not_cached() -> None:
    """A 5xx on an optional read returns {} but is asked for again."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(
            None, (), status=HTTPStatus.INTERNAL_SERVER_ERROR
        )
        assert await bhc._async_get_optional("http://test.com/x") == {}
        assert await bhc._async_get_optional("http://test.com/x") == {}
        assert mock_request.call_count == 2
        assert bhc._not_found_cache == {}

    await session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "exception"),
    [
        (HTTPStatus.UNAUTHORIZED, AuthFailedError),
        (HTTPStatus.TOO_MANY_REQUESTS, NotRespondingError),
    ],
)
async def test_get_optional_propagates_auth_and_rate_limit(status, exception) -> None:  # noqa: ANN001
    """An optional read still raises for a failed login or rate limiting."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.side_effect = ClientResponseError(None, (), status=status)
        with pytest.raises(exception):
            await bhc._async_get_optional("http://test.com/x")
        assert bhc._not_found_cache == {}

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_async_set_zone_manual_temp_heating() -> None:
    """Setpoint PUT issues correct URL and body."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)

    captured: dict[str, object] = {}

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        captured["method"] = method
        captured["url"] = url
        captured["args"] = args
        captured["kwargs"] = kwargs
        return _mock_json_response({})

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        await rrc2.async_set_zone_manual_temp_heating(DEVICE_ID, "zone1", 21.5)

    assert captured["method"] == "put"
    assert "/resource/zones/zone1/manualTemperatureHeating" in captured["url"]  # type: ignore[operator]
    assert captured["args"][0] == {"value": 21.5}

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_async_set_zone_clock_override_temp_heating() -> None:
    """The clock-mode override PUTs the clockOverride path with a float body."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)

    captured: dict[str, object] = {}

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        captured["method"] = method
        captured["url"] = url
        captured["args"] = args
        captured["kwargs"] = kwargs
        return _mock_json_response({})

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        await rrc2.async_set_zone_clock_override_temp_heating(DEVICE_ID, "zn1", 22.0)

    assert captured["method"] == "put"
    assert "/resource/zones/zn1/clockOverride/temperatureHeating" in captured["url"]  # type: ignore[operator]
    assert captured["args"][0] == {"value": 22.0}

    await session.close()


@pytest.mark.parametrize(
    ("status", "expected_level"),
    [
        (HTTPStatus.FORBIDDEN.value, "DEBUG"),
        (HTTPStatus.NOT_FOUND.value, "DEBUG"),
        (HTTPStatus.BAD_GATEWAY.value, "WARNING"),
        (HTTPStatus.INTERNAL_SERVER_ERROR.value, "WARNING"),
    ],
)
def test_log_endpoint_status_levels(caplog, status, expected_level) -> None:  # noqa: ANN001
    """Expected 403/404 bulk statuses log at debug; unexpected ones at warning.

    Regression test for issue #143 (log spamming).
    """
    endpoint = "/resource/devices/dev1/roomtemperature"
    bhc = HomeComAlt.__new__(HomeComAlt)
    bhc._server_error_counts = {}
    with caplog.at_level("DEBUG", logger="homecom_alt.base"):
        bhc._log_endpoint_status(endpoint, status)

    records = [r for r in caplog.records if r.name == "homecom_alt.base"]
    assert len(records) == 1
    assert records[0].levelname == expected_level
    assert endpoint in records[0].getMessage()
    assert str(status) in records[0].getMessage()


def test_log_endpoint_status_demotes_persistent_500(caplog) -> None:  # noqa: ANN001
    """Consecutive 500s on one endpoint demote to debug after the threshold.

    Some gateways answer optional endpoints (e.g. /resource/pool/* without a
    pool) with a persistent 500 instead of 404, which used to produce one
    warning per poll (hass#176). A different endpoint's counter is unaffected,
    and a successful payload resets the counter via the bulk parser.
    """
    endpoint = "/resource/pool/temperature"
    status = HTTPStatus.INTERNAL_SERVER_ERROR.value
    bhc = HomeComAlt.__new__(HomeComAlt)
    bhc._server_error_counts = {}

    with caplog.at_level("DEBUG", logger="homecom_alt.base"):
        for _ in range(5):
            bhc._log_endpoint_status(endpoint, status)
        # An unrelated endpoint still warns.
        bhc._log_endpoint_status("/resource/other", status)

    records = [r for r in caplog.records if r.name == "homecom_alt.base"]
    levels = [r.levelname for r in records]
    assert levels == ["WARNING"] * 3 + ["DEBUG"] * 2 + ["WARNING"]

    # The bulk parser resets the counter on a successful payload; simulate the
    # reset and confirm warnings resume.
    bhc._server_error_counts.pop(endpoint, None)
    caplog.clear()
    with caplog.at_level("DEBUG", logger="homecom_alt.base"):
        bhc._log_endpoint_status(endpoint, status)
    assert caplog.records[-1].levelname == "WARNING"


def _bulk_statuses_response(device_id, statuses):  # noqa: ANN001, ANN202
    """Build a bulk response with one (server status, gateway status) per path.

    A path whose gateway status is 200 carries ``{"value": 1}``.
    """
    paths = []
    for path, (server_status, gateway_status) in statuses.items():
        entry: dict[str, object] = {"resourcePath": path, "serverStatus": server_status}
        if server_status == HTTPStatus.OK.value:
            entry["gatewayResponse"] = {
                "status": gateway_status,
                "payload": {"value": 1},
            }
        paths.append(entry)
    return _mock_json_response([{"gatewayId": device_id, "resourcePaths": paths}])


def _warnings(caplog):  # noqa: ANN001, ANN202
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == "homecom_alt.base" and r.levelname == "WARNING"
    ]


@pytest.mark.asyncio
async def test_bulk_gateway_errors_warn_once_per_outage(caplog) -> None:  # noqa: ANN001
    """A cloud outage logs one warning, not one per endpoint and poll.

    During an outage every endpoint of a bulk request answers 502/504. That
    used to log a warning for each of them on every poll (about 40 lines per
    poll on a K 40 RF). Now the first request warns once with a summary, the
    following ones log at debug, and the first request without a gateway error
    ends the outage, so the next one warns again.
    """
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)
    ok = (HTTPStatus.OK.value, HTTPStatus.OK.value)
    timeout = (HTTPStatus.GATEWAY_TIMEOUT.value, None)
    bad_gateway = (HTTPStatus.OK.value, HTTPStatus.BAD_GATEWAY.value)
    paths = ["/system/a", "/system/b", "/system/c"]
    down = dict(zip(paths, [timeout, timeout, bad_gateway], strict=True))
    up = dict.fromkeys(paths, ok)

    async def bulk(statuses):  # noqa: ANN001, ANN202
        with patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(return_value=_bulk_statuses_response(DEVICE_ID, statuses)),
        ):
            return await bhc._async_request_bulk_single(DEVICE_ID, paths)

    with caplog.at_level("DEBUG", logger="homecom_alt.base"):
        assert await bulk(down) == {}
        first = _warnings(caplog)
        assert len(first) == 1
        assert "3 of 3 endpoints" in first[0]
        assert "502, 504" in first[0]
        # The per-endpoint lines are still there, at debug level.
        assert any(
            r.levelname == "DEBUG" and "/system/b returned 504" in r.getMessage()
            for r in caplog.records
        )
        assert bhc._last_endpoint_status[DEVICE_ID, "/system/c"] == 502

        caplog.clear()
        assert await bulk(down) == {}
        assert _warnings(caplog) == []

        caplog.clear()
        assert await bulk(up) == {path: {"value": 1} for path in paths}
        assert _warnings(caplog) == []
        assert (DEVICE_ID, "/system/c") not in bhc._last_endpoint_status

        caplog.clear()
        await bulk(down)
        assert len(_warnings(caplog)) == 1

    await session.close()


@pytest.mark.asyncio
async def test_bulk_gateway_errors_keep_other_statuses_and_devices(caplog) -> None:  # noqa: ANN001
    """Only gateway errors are summarised, and only for the device they hit.

    A 403 keeps its debug line and a 500 its own warning (hass#176 demotion).
    Readings that did arrive are returned next to the failed ones, and an
    outage of one gateway does not silence the warning for another.
    """
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)
    statuses = {
        "/system/ok": (HTTPStatus.OK.value, HTTPStatus.OK.value),
        "/system/slow": (HTTPStatus.GATEWAY_TIMEOUT.value, None),
        "/system/forbidden": (HTTPStatus.FORBIDDEN.value, None),
        "/system/broken": (HTTPStatus.INTERNAL_SERVER_ERROR.value, None),
    }

    async def bulk(device_id):  # noqa: ANN001, ANN202
        with patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(return_value=_bulk_statuses_response(device_id, statuses)),
        ):
            return await bhc._async_request_bulk_single(device_id, list(statuses))

    with caplog.at_level("DEBUG", logger="homecom_alt.base"):
        assert await bulk(DEVICE_ID) == {"/system/ok": {"value": 1}}
        warnings = _warnings(caplog)
        assert len(warnings) == 2
        assert "Endpoint /system/broken returned 500" in warnings
        assert any("1 of 4 endpoints" in w and "504" in w for w in warnings)
        assert not any("/system/forbidden" in w for w in warnings)

        caplog.clear()
        await bulk("other-gateway")
        assert any(
            "for device other-gateway returned 504" in w for w in _warnings(caplog)
        )

    await session.close()


@pytest.mark.asyncio
async def test_async_get_firmware_or_default_falls_back_on_not_responding() -> None:
    """A non-responding firmware endpoint must not abort the caller (#171)."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    # Endpoint times out -> placeholder instead of propagating NotRespondingError.
    bhc.async_get_firmware = AsyncMock(
        side_effect=NotRespondingError("versionFirmware is not responding")
    )
    assert await bhc.async_get_firmware_or_default("079420722") == {"value": "unknown"}

    # Missing/None payload also yields the placeholder.
    bhc.async_get_firmware = AsyncMock(return_value=None)
    assert await bhc.async_get_firmware_or_default("079420722") == {"value": "unknown"}

    # A real value is passed through unchanged.
    bhc.async_get_firmware = AsyncMock(return_value={"value": "1.2.3"})
    assert await bhc.async_get_firmware_or_default("079420722") == {"value": "1.2.3"}

    await session.close()


# ===========================================================================
# hass#246: a CT200 answering concurrent bulks past the timeout
# ===========================================================================


@pytest.mark.asyncio
async def test_bulk_requests_wait_past_pointt_deadline() -> None:
    """A /bulk POST waits past PointT's ~16 s per-resource deadline (hass#246).

    PointT answers a resource the gateway missed with 406 at ~15.5-16 s; the
    15 s timeout cut that partial answer off and failed the whole update.
    """
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)

    with patch.object(ClientSession, "request", new=AsyncMock()) as mock_request:
        mock_request.return_value = MagicMock(status=HTTPStatus.OK.value)
        await bhc._async_http_request(
            "post", BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_BULK, [], JSON
        )
        assert mock_request.call_args.kwargs["timeout"] is BULK_TIMEOUT
        await bhc._async_http_request("get", BOSCHCOM_DOMAIN + "/pointt-api/x")
        assert mock_request.call_args.kwargs["timeout"] is DEFAULT_TIMEOUT

    assert BULK_TIMEOUT.total is not None
    assert BULK_TIMEOUT.total > 16

    await session.close()


def _rrc2_ref_ids(prefix, count):  # noqa: ANN001, ANN202
    return {"references": [{"id": f"/{prefix}{i}"} for i in range(1, count + 1)]}


def _rrc2_big_system_route(log, *, fail_chunk=None, delay=0.0):  # noqa: ANN001, ANN202
    """Route a 10-zone, 12-device CT200; record every bulk POST.

    Each bulk payload is the path itself, so the mapping back can be checked.
    ``fail_chunk`` makes the n-th bulk POST (0 = static) time out.
    """
    roots = {
        "/zones": _rrc2_ref_ids("zones/zn", 10),
        "/heatingCircuits": _rrc2_ref_ids("heatingCircuits/hc", 1),
        "/dhwCircuits": _rrc2_ref_ids("dhwCircuits/dhw", 1),
        "/devices": _rrc2_ref_ids("devices/device", 12),
    }
    state = {"in_flight": 0, "max_in_flight": 0}

    async def route(method, url, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202, ARG001
        if "bulk" not in url:
            return {}
        paths = args[0][0]["resourcePaths"]
        index = len(log)
        log.append(paths)
        state["in_flight"] += 1
        state["max_in_flight"] = max(state["max_in_flight"], state["in_flight"])
        try:
            await asyncio.sleep(delay)
            if index == fail_chunk:
                raise NotRespondingError(f"{url} is not responding")
            return _mock_json_response(
                _build_bulk_response(
                    paths, lambda path: roots.get(path, {"value": path})
                )
            )
        finally:
            state["in_flight"] -= 1

    return route, state


@pytest.mark.asyncio
async def test_rrc2_packs_sub_resources_into_sequential_bulks() -> None:
    """All zone/HC/DHW/device paths go into few bulks, one at a time (hass#246).

    A 10-zone CT200 with 12 thermostats used to get ~25 bulk POSTs per poll,
    most of them in flight at once.
    """
    session = ClientSession()
    rrc2 = _make_rrc2(session)
    log: list[list[str]] = []
    route, state = _rrc2_big_system_route(log, delay=0.01)

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await rrc2.async_update(DEVICE_ID)

    packed = sum(len(paths) for paths in log[1:])
    assert packed == 10 * 7 + 12 + 11 + 12 * 7
    assert len(log) == 1 + -(-packed // MAX_BULK_ENDPOINTS)
    assert all(len(paths) <= MAX_BULK_ENDPOINTS for paths in log)
    assert state["max_in_flight"] == 1

    # Every ref still gets its own values.
    assert result.zones[9]["temperatureActual"] == {
        "value": "/zones/zn10/temperatureActual"
    }
    assert result.zones[0]["clockOverrideTemperatureHeating"] == {
        "value": "/zones/zn1/clockOverride/temperatureHeating"
    }
    assert result.heating_circuits[0]["control"] == {
        "value": "/heatingCircuits/hc1/control"
    }
    assert result.dhw_circuits[0]["thermalDisinfectLastResult"]["value"].startswith(
        "/dhwCircuits/dhw1/"
    )
    assert result.devices[11]["childLockEnabled"]["value"].startswith(
        "/devices/device12/"
    )

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_slow_chunk_only_loses_its_own_values() -> None:
    """One timed-out chunk leaves its fields empty; the update still succeeds."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)
    log: list[list[str]] = []
    route, _ = _rrc2_big_system_route(log, fail_chunk=1)

    with patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)):
        result = await rrc2.async_update(DEVICE_ID)

    # The first packed chunk (zones 1-5) failed; the rest arrived.
    assert result.zones[0]["temperatureActual"] is None
    assert result.zones[9]["temperatureActual"] == {
        "value": "/zones/zn10/temperatureActual"
    }
    assert result.devices[0]["type"] == {"value": "/devices/device1/type"}

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_static_bulk_timeout_still_fails_the_update() -> None:
    """Without the static bulk there are no zones: that failure propagates."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)
    route, _ = _rrc2_big_system_route([], fail_chunk=0)

    with (
        patch.object(rrc2, "_async_http_request", new=AsyncMock(side_effect=route)),
        pytest.raises(NotRespondingError),
    ):
        await rrc2.async_update(DEVICE_ID)

    await session.close()


@pytest.mark.asyncio
async def test_partial_bulk_raises_when_no_chunk_answers() -> None:
    """partial=True still raises when every chunk failed; the default raises at once."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)
    endpoints = [f"/system/p{i}" for i in range(MAX_BULK_ENDPOINTS + 5)]
    failing = AsyncMock(side_effect=NotRespondingError("not responding"))

    with patch.object(bhc, "_async_request_bulk_single", new=failing):
        with pytest.raises(NotRespondingError):
            await bhc.async_request_bulk(DEVICE_ID, endpoints, partial=True)
        assert failing.await_count == 2

        failing.reset_mock()
        with pytest.raises(NotRespondingError):
            await bhc.async_request_bulk(DEVICE_ID, endpoints)
        assert failing.await_count == 1

    await session.close()


@pytest.mark.asyncio
async def test_rrc2_serializes_bulks_per_gateway() -> None:
    """Concurrent bulk calls queue per gateway on RRC2, not on other clients."""
    session = ClientSession()
    rrc2 = _make_rrc2(session)
    k40 = HomeComK40(session, _make_options(), DEVICE_ID, auth_provider=False)
    in_flight: dict[str, int] = {"now": 0, "max": 0}

    async def send(device_id, endpoints):  # noqa: ANN001, ANN202, ARG001
        in_flight["now"] += 1
        in_flight["max"] = max(in_flight["max"], in_flight["now"])
        await asyncio.sleep(0.01)
        in_flight["now"] -= 1
        return {}

    for client, expected in ((rrc2, 1), (k40, 3)):
        in_flight.update(now=0, max=0)
        with patch.object(client, "_async_send_bulk", new=AsyncMock(side_effect=send)):
            await asyncio.gather(
                *(
                    client._async_request_bulk_single(DEVICE_ID, ["/x"])
                    for _ in range(3)
                )
            )
        assert in_flight["max"] == expected

    # Another gateway on the same RRC2 client is not held up.
    in_flight.update(now=0, max=0)
    with patch.object(rrc2, "_async_send_bulk", new=AsyncMock(side_effect=send)):
        await asyncio.gather(
            rrc2._async_request_bulk_single(DEVICE_ID, ["/x"]),
            rrc2._async_request_bulk_single("other-gateway", ["/x"]),
        )
    assert in_flight["max"] == 2

    await session.close()


@pytest.mark.asyncio
async def test_bulk_406_is_summarised_as_a_gateway_error(caplog) -> None:  # noqa: ANN001
    """A burst of per-resource 406s is one warning, not one per resource (hass#246)."""
    session = ClientSession()
    bhc = await HomeComAlt.create(session, _make_options(), auth_provider=True)
    not_acceptable = (HTTPStatus.OK.value, HTTPStatus.NOT_ACCEPTABLE.value)
    statuses = {
        "/zones/zn9/temperatureActual": not_acceptable,
        "/zones/zn8/temperatureHeatingSetpoint": not_acceptable,
        "/devices/device8/type": not_acceptable,
        "/zones/zn1/name": (HTTPStatus.OK.value, HTTPStatus.OK.value),
    }

    with (
        caplog.at_level("DEBUG", logger="homecom_alt.base"),
        patch.object(
            bhc,
            "_async_http_request",
            new=AsyncMock(return_value=_bulk_statuses_response(DEVICE_ID, statuses)),
        ),
    ):
        result = await bhc._async_request_bulk_single(DEVICE_ID, list(statuses))

    assert result == {"/zones/zn1/name": {"value": 1}}
    warnings = _warnings(caplog)
    assert len(warnings) == 1
    assert "3 of 4 endpoints" in warnings[0]
    assert "406" in warnings[0]
    # The status stays available to callers that explain a missing payload.
    assert bhc._last_endpoint_status[DEVICE_ID, "/devices/device8/type"] == 406

    await session.close()
