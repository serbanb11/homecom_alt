"""Python wrapper for controlling homecom easy devices."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

import jwt
from aiohttp import (
    ClientConnectorError,
    ClientResponseError,
    ClientSession,
    ClientTimeout,
    ContentTypeError,
)
from tenacity import (
    after_log,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_incrementing,
)

from .const import (
    BOSCHCOM_DOMAIN,
    BOSCHCOM_ENDPOINT_BULK,
    BOSCHCOM_ENDPOINT_DWH_WATER_TOTAL_CONSUMPTION,
    BOSCHCOM_ENDPOINT_FIRMWARE,
    BOSCHCOM_ENDPOINT_GATEWAYS,
    BOSCHCOM_ENDPOINT_HS_ACTUAL_POWER,
    BOSCHCOM_ENDPOINT_HS_ELECTRICITY_TOTAL_CONSUMPTION,
    BOSCHCOM_ENDPOINT_HS_OPERATION_HOURS,
    BOSCHCOM_ENDPOINT_HS_POWER_PERCENTAGE,
    BOSCHCOM_ENDPOINT_HS_TOTAL_NUMBER_OF_STARTS,
    BOSCHCOM_ENDPOINT_NOTIFICATIONS,
    BOSCHCOM_ENDPOINT_PV_LIST,
    BOSCHCOM_ENDPOINT_SYSTEM_BRAND,
    BOSCHCOM_ENDPOINT_SYSTEM_HEALTH_STATUS,
    BOSCHCOM_ENDPOINT_SYSTEM_INFO,
    BOSCHCOM_ENDPOINT_TIME,
    BOSCHCOM_ENDPOINT_TIME2,
    BULK_TIMEOUT,
    DEFAULT_TIMEOUT,
    JSON,
    MAX_BULK_ENDPOINTS,
    OAUTH_BROWSER_VERIFIER,
    OAUTH_DOMAIN,
    OAUTH_ENDPOINT,
    OAUTH_PARAMS,
    OAUTH_PARAMS_BUDERUS,
    OAUTH_REFRESH_PARAMS,
    TOKEN_TIMEOUT,
    URLENCODED,
)
from .exceptions import (
    ApiError,
    AuthFailedError,
    InvalidSensorDataError,
    NotRespondingError,
)

if TYPE_CHECKING:
    from .model import (
        ConnectionOptions,
    )

_LOGGER = logging.getLogger(__name__)

_NOT_FOUND_CACHE_TTL: float = 86400.0  # 24 hours

# Per-endpoint statuses that are expected for unsupported/forbidden resources.
# These are logged at debug level to avoid spamming the log (see issue #143).
_EXPECTED_ENDPOINT_STATUSES: frozenset[int] = frozenset(
    {HTTPStatus.FORBIDDEN.value, HTTPStatus.NOT_FOUND.value}
)

# Some gateways answer optional endpoints (e.g. /resource/pool/* on a unit
# without a pool) with a persistent 500 instead of 404. After this many
# consecutive 500s an endpoint's warnings demote to debug so a permanent
# condition doesn't produce a warning per poll (hass#176). The endpoint keeps
# being polled — unlike a 404 it is never cached away, because a run of 500s
# can also be a recoverable cloud outage.
_SERVER_ERROR_DEMOTE_THRESHOLD = 3

# Per-endpoint bulk statuses that mean the cloud could not reach the gateway.
# During such an outage every endpoint of a bulk request answers like this, so
# they are summarised in one warning per outage instead of one per endpoint.
# 406 is what PointT answers for a resource the gateway did not deliver in time
# (hass#180, hass#246): one WARNING per resource came to 40-55 lines an hour.
_GATEWAY_ERROR_STATUSES: frozenset[int] = frozenset(
    {
        HTTPStatus.NOT_ACCEPTABLE.value,
        HTTPStatus.BAD_GATEWAY.value,
        HTTPStatus.SERVICE_UNAVAILABLE.value,
        HTTPStatus.GATEWAY_TIMEOUT.value,
    }
)


class HomeComAlt:
    """Main class to perform HomeCom Easy requests."""

    # Send at most one /bulk request per gateway at a time. A CT200 started
    # answering concurrent bulks late (past the timeout) while sequential ones
    # took about a second each (bosch-homecom-hass#246); the HomeCom app never
    # runs them concurrently either. Opt-in per device class.
    _serialize_bulk: bool = False

    def __init__(
        self, session: ClientSession, options: ConnectionOptions, auth_provider: bool
    ) -> None:
        """Initialize."""
        self._options = options
        self._session = session
        self._count = 0
        self._update_errors: int = 0
        self._auth_provider = auth_provider
        self._oauth_params = (
            OAUTH_PARAMS_BUDERUS if options.brand == "buderus" else OAUTH_PARAMS
        )
        self._oauth_refresh_params = OAUTH_REFRESH_PARAMS
        self._lock = asyncio.Lock()
        self._not_found_cache: dict[str, float] = {}
        self._server_error_counts: dict[str, int] = {}
        # Last non-OK bulk status per (device, endpoint), cleared on success, so
        # a device class can say why a required endpoint produced no payload.
        self._last_endpoint_status: dict[tuple[str, str], int] = {}
        # Devices whose current gateway-error outage has already been warned
        # about; cleared by the first bulk request that gets none.
        self._gateway_error_outages: set[str] = set()
        # One lock per gateway, used when _serialize_bulk is set.
        self._bulk_locks: dict[str, asyncio.Lock] = {}

    @property
    def refresh_token(self) -> str | None:
        """Return the refresh token."""
        return self._options.refresh_token

    @refresh_token.setter
    def refresh_token(self, value: str) -> None:
        """Set the refresh token."""
        self._options.refresh_token = value

    @property
    def token(self) -> str | None:
        """Return the access token."""
        return self._options.token

    @token.setter
    def token(self, value: str) -> None:
        """Set the access token."""
        self._options.token = value

    @classmethod
    async def create(
        cls, session: ClientSession, options: ConnectionOptions, auth_provider: bool
    ) -> HomeComAlt:
        """Create a new device instance."""
        return cls(session, options, auth_provider)

    async def async_request_bulk(
        self, device_id: str, endpoints: list[str], *, partial: bool = False
    ) -> dict[str, Any] | None:
        """Retrieve data from the device with an endpoint bundling multiple requests.

        Automatically chunks into multiple calls if more than
        MAX_BULK_ENDPOINTS are requested (API limit); the chunks are sent one
        after another. With ``partial``, a chunk that does not answer
        (NotRespondingError) only loses its own endpoints: the others are
        returned, and the error is raised only when no chunk answered.
        """
        await self.get_token()

        if len(endpoints) <= MAX_BULK_ENDPOINTS:
            return await self._async_request_bulk_single(device_id, endpoints)

        # Chunk into multiple bulk calls
        result: dict[str, Any] = {}
        failure: NotRespondingError | None = None
        answered = False
        for i in range(0, len(endpoints), MAX_BULK_ENDPOINTS):
            chunk = endpoints[i : i + MAX_BULK_ENDPOINTS]
            try:
                chunk_result = await self._async_request_bulk_single(device_id, chunk)
            except NotRespondingError as error:
                if not partial:
                    raise
                _LOGGER.warning(
                    "Bulk request for %s of %s endpoints of device %s failed, "
                    "continuing with the rest: %s",
                    len(chunk),
                    len(endpoints),
                    device_id,
                    error,
                )
                failure = error
                continue
            answered = True
            if chunk_result:
                result.update(chunk_result)
        if failure is not None and not answered:
            raise failure
        return result or None

    async def _async_request_bulk_single(
        self, device_id: str, endpoints: list[str]
    ) -> dict[str, Any] | None:
        """Send a single bulk request for up to 30 endpoints."""
        if not self._serialize_bulk:
            return await self._async_send_bulk(device_id, endpoints)
        lock = self._bulk_locks.setdefault(device_id, asyncio.Lock())
        async with lock:
            return await self._async_send_bulk(device_id, endpoints)

    async def _async_send_bulk(
        self, device_id: str, endpoints: list[str]
    ) -> dict[str, Any] | None:
        """Post one bulk request and parse its per-endpoint answers."""
        # The bulk endpoint expects resource paths WITHOUT the "/resource"
        # prefix; sending the full path returns serverStatus 403 with a null
        # gatewayResponse. Strip on send and map back to original keys when
        # parsing the response.
        sent_to_original: dict[str, str] = {
            e.removeprefix("/resource"): e for e in endpoints
        }
        response = await self._async_http_request(
            "post",
            BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_BULK,
            [
                {
                    "gatewayId": device_id,
                    "resourcePaths": list(sent_to_original.keys()),
                }
            ],
            JSON,
        )
        json_response = await self._to_data(response)
        if json_response is None:
            return None

        result: dict[str, Any] = {}
        gateway_errors: list[tuple[str, int]] = []
        try:
            device_response = json_response[0]
            endpoint_responses = device_response["resourcePaths"]
            for endpoint_response in endpoint_responses:
                returned_path = endpoint_response["resourcePath"]
                endpoint = sent_to_original.get(returned_path, returned_path)
                status = endpoint_response["serverStatus"]
                if status == HTTPStatus.OK.value:
                    device_endpoint_response = endpoint_response["gatewayResponse"]
                    status = device_endpoint_response["status"]
                if status != HTTPStatus.OK.value:
                    self._last_endpoint_status[device_id, endpoint] = status
                    if status in _GATEWAY_ERROR_STATUSES:
                        _LOGGER.debug("Endpoint %s returned %s", endpoint, status)
                        gateway_errors.append((endpoint, status))
                    else:
                        self._log_endpoint_status(endpoint, status)
                    continue
                payload = device_endpoint_response["payload"]
                self._server_error_counts.pop(endpoint, None)
                self._last_endpoint_status.pop((device_id, endpoint), None)
                result[endpoint] = payload
        except (KeyError, IndexError, TypeError):
            return None
        if gateway_errors:
            self._log_gateway_errors(device_id, gateway_errors, len(endpoints))
        else:
            self._gateway_error_outages.discard(device_id)
        return result

    def _log_gateway_errors(
        self, device_id: str, errors: list[tuple[str, int]], requested: int
    ) -> None:
        """Summarise the gateway errors of one bulk request in a single line.

        Only the first bulk request of an outage warns; later ones log at
        debug level until a bulk request for the device gets no gateway error.
        """
        statuses = ", ".join(str(s) for s in sorted({status for _, status in errors}))
        if device_id in self._gateway_error_outages:
            _LOGGER.debug(
                "%s of %s endpoints for device %s still returned %s",
                len(errors),
                requested,
                device_id,
                statuses,
            )
            return
        self._gateway_error_outages.add(device_id)
        _LOGGER.warning(
            "%s of %s endpoints for device %s returned %s (e.g. %s); further "
            "gateway errors are logged at debug level until it answers again",
            len(errors),
            requested,
            device_id,
            statuses,
            errors[0][0],
        )

    def _log_endpoint_status(self, endpoint: str, status: int) -> None:
        """Log a non-OK per-endpoint bulk status.

        Expected statuses (403/404) for unsupported or forbidden resources are
        logged at debug level to avoid spamming the log; anything else is a
        warning (see issue #143), except a 500 that keeps repeating for the
        same endpoint, which demotes to debug after
        _SERVER_ERROR_DEMOTE_THRESHOLD consecutive occurrences.
        """
        if status in _EXPECTED_ENDPOINT_STATUSES:
            _LOGGER.debug("Endpoint %s returned %s", endpoint, status)
            return
        if status == HTTPStatus.INTERNAL_SERVER_ERROR.value:
            count = self._server_error_counts.get(endpoint, 0) + 1
            self._server_error_counts[endpoint] = count
            if count > _SERVER_ERROR_DEMOTE_THRESHOLD:
                _LOGGER.debug(
                    "Endpoint %s returned %s (%s consecutive)", endpoint, status, count
                )
                return
        _LOGGER.warning("Endpoint %s returned %s", endpoint, status)

    async def _async_http_request(  # noqa: PLR0912
        self,
        method: str,
        url: str,
        data: Any | None = None,
        req_type: int | None = None,
    ) -> Any:
        """Retrieve data from the device."""
        if method.upper() == "GET" and url in self._not_found_cache:
            if time.monotonic() - self._not_found_cache[url] < _NOT_FOUND_CACHE_TTL:
                _LOGGER.debug("Skipping cached 404 endpoint %s", url)
                return {}
            del self._not_found_cache[url]

        headers = {
            "Authorization": f"Bearer {self._options.token}",  # Set Bearer token
            "Accept-Encoding": "gzip, deflate, br",
        }
        # JSON request
        if req_type == JSON:
            headers["Content-Type"] = "application/json; charset=UTF-8"
        elif req_type == URLENCODED:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        try:
            _LOGGER.debug("Requesting %s, method: %s", url, method)
            resp = await self._session.request(
                method,
                url,
                raise_for_status=True,
                data=data if req_type != JSON else None,
                json=data if req_type == JSON else None,
                timeout=self._timeout_for(url),
                headers=headers,
                skip_auto_headers=["Accept"],
                allow_redirects=True,
            )
        except ClientResponseError as error:
            if error.status == HTTPStatus.UNAUTHORIZED.value:
                raise AuthFailedError("Authorization has failed") from error
            if (
                error.status == HTTPStatus.BAD_REQUEST.value
                and url == "https://singlekey-id.com/auth/connect/token"
            ):
                return None
            # 403/404 are tolerated on reads, which probe resources a device may
            # not have, and 502/504 are tolerated on reads as transient gateway
            # errors. A write must never look like success in either case: it
            # used to return {} here, so the caller carried on and the value
            # simply reverted on the next poll (hass#170), or the command was
            # dropped without anyone noticing (hass#219).
            if method.upper() == "PUT" and error.status in (
                HTTPStatus.FORBIDDEN.value,
                HTTPStatus.NOT_FOUND.value,
            ):
                raise ApiError(f"Write to {url} was refused: {error.status}") from error
            if method.upper() == "PUT" and error.status in (
                HTTPStatus.BAD_GATEWAY.value,
                HTTPStatus.GATEWAY_TIMEOUT.value,
            ):
                raise ApiError(
                    f"Write to {url} did not reach the gateway: {error.status}"
                ) from error
            if error.status == HTTPStatus.NOT_FOUND.value:
                _LOGGER.debug("Endpoint %s returned %s", url, error.status)
                if method.upper() == "GET":
                    self._not_found_cache[url] = time.monotonic()
                return {}
            if error.status == HTTPStatus.FORBIDDEN.value:
                _LOGGER.debug("Endpoint %s returned %s", url, error.status)
                return {}
            if error.status in (
                HTTPStatus.BAD_GATEWAY.value,  # 502
                HTTPStatus.GATEWAY_TIMEOUT.value,  # 504
            ):
                _LOGGER.warning("Endpoint %s returned %s", url, error.status)
                return {}
            if error.status == HTTPStatus.TOO_MANY_REQUESTS.value:
                _LOGGER.warning("Endpoint %s returned %s", url, error.status)
                raise NotRespondingError(f"{url} is rate limited") from error
            raise ApiError(
                f"Invalid response from url {url}: {error.status}"
            ) from error
        except (TimeoutError, ClientConnectorError) as error:
            raise NotRespondingError(f"{url} is not responding") from error

        _LOGGER.debug("Data retrieved from %s, status: %s", url, resp.status)
        if resp.status not in {HTTPStatus.OK.value, HTTPStatus.NO_CONTENT.value}:
            raise ApiError(f"Invalid response from {url}: {resp.status}")

        return resp

    @staticmethod
    def _timeout_for(url: str) -> ClientTimeout:
        """Return the client timeout for a request to ``url``."""
        if url == OAUTH_DOMAIN + OAUTH_ENDPOINT:
            return TOKEN_TIMEOUT
        if url == BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_BULK:
            return BULK_TIMEOUT
        return DEFAULT_TIMEOUT

    async def _async_get_optional(self, url: str) -> Any:
        """GET a resource the device may not serve, as {} when it refuses.

        Some gateways refuse optional resources with a status other than
        403/404: a CT200 answers /energy/historyHourly with 412, which failed
        the whole update (bosch-homecom-hass#245). A refused read returns {},
        like a 404 does. A 4xx is remembered for _NOT_FOUND_CACHE_TTL so the
        resource is not asked for again on every poll; a 5xx is not.
        AuthFailedError and NotRespondingError still propagate.
        """
        try:
            return await self._async_http_request("get", url)
        except ApiError as error:
            cause = error.__cause__
            status = cause.status if isinstance(cause, ClientResponseError) else None
            _LOGGER.debug("Optional endpoint %s unavailable: %s", url, error)
            if status is not None and 400 <= status < 500:  # noqa: PLR2004
                self._not_found_cache[url] = time.monotonic()
            return {}

    @staticmethod
    async def _to_data(response: Any) -> Any | None:
        if not response:
            return None
        try:
            return await response.json()
        except (ValueError, ContentTypeError) as error:
            _LOGGER.warning("Failed to parse response as JSON: %s", error)
            return None

    @retry(
        retry=retry_if_exception_type(NotRespondingError),
        stop=stop_after_attempt(5),
        wait=wait_incrementing(start=5, increment=5),
        after=after_log(_LOGGER, logging.DEBUG),
    )
    async def async_get_devices(self) -> Any:
        """Get devices."""
        await self.get_token()
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_GATEWAYS,
        )
        if not response:
            # A refused (403/404) or unavailable (502/504) listing comes back as
            # {} rather than a response. An account with only Matter-commissioned
            # devices has no pointt gateway to list, so that is an empty listing,
            # not a crash on .json() that locks the account out (hass#203).
            _LOGGER.debug("Gateway listing unavailable, treating it as empty")
            return []
        try:
            return response.json()
        except ValueError as error:
            raise InvalidSensorDataError("Invalid devices data") from error

    async def async_get_firmware(self, device_id: str) -> Any:
        """Get firmware."""
        await self.get_token()
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_FIRMWARE,
        )
        return await self._to_data(response)

    async def async_get_firmware_or_default(self, device_id: str) -> Any:
        """Get firmware, or a placeholder if the endpoint does not respond.

        Firmware is cosmetic ``sw_version`` metadata. The versionFirmware endpoint
        is flaky on some gateways, so a failure here must not abort a device
        update (which would leave the whole entity unavailable). Falls back to
        ``{"value": "unknown"}`` on any transport/API failure or missing value.
        """
        try:
            firmware = await self.async_get_firmware(device_id)
        except (ApiError, NotRespondingError, TimeoutError):
            firmware = None
        if not isinstance(firmware, dict) or "value" not in firmware:
            return {"value": "unknown"}
        return firmware

    async def async_get_system_info(self, device_id: str) -> Any:
        """Get system info."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_SYSTEM_INFO,
        )
        return await self._to_data(response)

    async def async_get_system_health_status(self, device_id: str) -> Any:
        """Get system health status (ok/error/maintenance)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_SYSTEM_HEALTH_STATUS,
        )
        return await self._to_data(response)

    async def async_get_system_brand(self, device_id: str) -> Any:
        """Get system brand identifier."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_SYSTEM_BRAND,
        )
        return await self._to_data(response)

    async def async_get_hs_total_number_of_starts(self, device_id: str) -> Any:
        """Get total heat-source number of starts (top-level, not hs1)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_HS_TOTAL_NUMBER_OF_STARTS,
        )
        return await self._to_data(response)

    async def async_get_hs_actual_power(self, device_id: str) -> Any:
        """Get current heat-source power draw (hs1/actualPower)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_HS_ACTUAL_POWER,
        )
        return await self._to_data(response)

    async def async_get_hs_power_percentage(self, device_id: str) -> Any:
        """Get heat-source power percentage (hs1/powerPercentage)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_HS_POWER_PERCENTAGE,
        )
        return await self._to_data(response)

    async def async_get_hs_operation_hours(self, device_id: str) -> Any:
        """Get cumulative heat-source operating hours (hs1/operationHours)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_HS_OPERATION_HOURS,
        )
        return await self._to_data(response)

    async def async_get_hs_electricity_total_consumption(self, device_id: str) -> Any:
        """Get total electricity consumed by heat sources (kWh)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_HS_ELECTRICITY_TOTAL_CONSUMPTION,
        )
        return await self._to_data(response)

    async def async_get_dhw_water_total_consumption(self, device_id: str) -> Any:
        """Get total DHW water consumption (litres, top-level dhwCircuits)."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_DWH_WATER_TOTAL_CONSUMPTION,
        )
        return await self._to_data(response)

    async def async_get_notifications(self, device_id: str) -> Any:
        """Get notifications."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_NOTIFICATIONS,
        )
        return await self._to_data(response)

    async def async_get_pv_list(self, device_id: str) -> Any:
        """Get pv list."""
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN
            + BOSCHCOM_ENDPOINT_GATEWAYS
            + device_id
            + BOSCHCOM_ENDPOINT_PV_LIST,
        )
        return await self._to_data(response)

    async def async_get_time(self, device_id: str) -> Any:
        """Get gateway time."""
        last_exc: Exception | None = None

        for ep in (BOSCHCOM_ENDPOINT_TIME, BOSCHCOM_ENDPOINT_TIME2):
            try:
                response = await self._async_http_request(
                    "get",
                    BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_GATEWAYS + device_id + ep,
                )
                if isinstance(response, dict) and response == {}:
                    raise ApiError(f"{ep} not supported for this device.")  # noqa: TRY301
                return await self._to_data(response)
            except AuthFailedError:
                raise
            except (ApiError, NotRespondingError) as exc:
                last_exc = exc
                continue
        raise last_exc or ApiError("Both time endpoints failed.")

    def token_expires_at(self) -> datetime | None:
        """Return when the access token expires (UTC), or None if unknown.

        The signature is not verified (same as :meth:`check_jwt`) — the ``exp``
        claim is only used to decide when to refresh or reconnect.
        """
        if not self._options.token:
            return None
        try:
            exp = jwt.decode(
                self._options.token, options={"verify_signature": False}
            ).get("exp")
        except jwt.DecodeError as err:
            _LOGGER.error("Invalid token: %s", err)
            return None
        if exp is None:
            _LOGGER.error("Token missing 'exp' claim")
            return None
        return datetime.fromtimestamp(exp, UTC)

    def check_jwt(self) -> bool:
        """Check if token is expired."""
        expires_at = self.token_expires_at()
        if expires_at is None:
            return False
        return datetime.now(UTC) < expires_at - timedelta(minutes=5)

    async def get_token(self, *, force: bool = False) -> bool | None:
        """Retrieve a new token using the refresh token.

        With ``force`` the :meth:`check_jwt` early-returns are skipped and the
        refresh-token exchange is always attempted. Callers need this when a
        token that still looks valid has been rejected by a peer — a stale MQTT
        password, for instance — because :meth:`check_jwt` would otherwise hand
        back the very token that was just refused. The lock is taken either way:
        refresh tokens are single-use, so concurrent callers must serialise.

        Serialising alone is not enough for ``force``: two forced callers both
        skip the ``check_jwt`` guard, so the second would refresh again with the
        token the first just rotated in. The token seen before the lock is
        therefore compared inside it — if it has already changed, another caller
        refreshed while we waited and we return without spending a second token.
        """
        if self._auth_provider:
            if not force and self.check_jwt():
                return None

            token_before = self._options.token
            async with self._lock:
                if not force and self.check_jwt():
                    return None
                if force and self._options.token != token_before:
                    return None

                if self._options.refresh_token:
                    data = {**self._oauth_refresh_params}
                    data["refresh_token"] = self._options.refresh_token
                    response = await self._async_http_request(
                        "post", OAUTH_DOMAIN + OAUTH_ENDPOINT, data, 2
                    )
                    if response is not None:
                        try:
                            response_json = await response.json()
                        except ValueError as error:
                            raise InvalidSensorDataError(
                                "Invalid devices data"
                            ) from error

                        if response_json:
                            self._options.token = response_json["access_token"]
                            self._options.refresh_token = response_json["refresh_token"]
                            return True

                if self._options.code:
                    response = await self.validate_auth(
                        self._options.code, OAUTH_BROWSER_VERIFIER
                    )
                    if response:
                        self._options.code = None
                        self._options.token = response["access_token"]
                        self._options.refresh_token = response["refresh_token"]
                        return True
                raise AuthFailedError("Failed to refresh")
        return None

    async def validate_auth(self, code: str, code_verifier: str) -> Any | None:
        """Get access and refresh token from singlekey-id."""
        response = await self._async_http_request(
            "post",
            OAUTH_DOMAIN + OAUTH_ENDPOINT,
            "code="
            + code
            + "&"
            + urlencode(self._oauth_params)
            + "&code_verifier="
            + code_verifier,
            2,
        )
        try:
            return await response.json()
        except ValueError as error:
            raise AuthFailedError("Authorization has failed") from error

    async def async_action_universal_get(self, device_id: str, path: str) -> Any:
        """Query any endpoint."""
        await self.get_token()
        response = await self._async_http_request(
            "get",
            BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_GATEWAYS + device_id + path,
        )
        return await self._to_data(response)

    async def async_action_universal_put(
        self, device_id: str, path: str, value: Any
    ) -> None:
        """Write any endpoint's ``value`` field."""
        await self.get_token()
        await self._async_http_request(
            "put",
            BOSCHCOM_DOMAIN + BOSCHCOM_ENDPOINT_GATEWAYS + device_id + path,
            {"value": value},
            1,
        )
