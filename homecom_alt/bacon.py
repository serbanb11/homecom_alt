"""Support for Bosch HomeCom Matter/"Bacon"-commissioned devices.

These units (serial numbers like ``86DM-580-...``) are commissioned through the
HomeCom Easy app over Matter and are managed by Bosch's *bacon* backend. They do
**not** appear in the classic pointt ``/gateways/`` listing, so the REST device
classes in this library never see them. Instead they are read and controlled via
an AWS-IoT-style **device shadow** exposed over MQTT 5 (WebSocket).

Three supported appliance families speak this protocol: Midea-based RAC air
conditioners (:class:`HomeComBaconRac`), Air 4000i-class air purifiers
(:class:`HomeComBaconAp`) and Dry 4000i/6000i/8000i dehumidifiers
(:class:`HomeComBaconDh`). The claiming endpoint hands out bare serials, so which
one a serial is can only be told after connecting — see
:func:`async_classify_bacon_device`.

Protocol (reverse-engineered from HomeCom Easy 4.0.0, verified live):

* Broker ``wss://broker.euc1.bacon.bosch-tt-cw.com:443/mqtt`` (MQTT v5, ws
  subprotocol ``mqtt``).
* ClientID must be a 64-char lowercase hex string, otherwise CONNACK is refused.
* WebSocket upgrade headers: ``Authorization: Bearer <token>`` and a ``User-Agent``.
* MQTT CONNECT: username = JWT ``sub`` claim, password = the raw access token.
* State read: publish empty to ``users/{sub}/devices/{serial}/shadows/state/get`` and
  read the reply on ``.../get/accepted``.
* Control: publish ``{"state": {"desired": {...}}}`` to ``.../shadows/state/update``.

Three channels live under ``users/{sub}/devices/{serial}/``, and only the first is
request/response:

* ``shadows/{state,schedule}/…`` — the shadow above. Not retained: nothing arrives
  until a ``get`` is published or the device reports a change.
* ``topics/{sensor,meta,info}`` — **push only**. No request verb exists anywhere in
  the app, so these cannot be polled; the device publishes on its own cadence
  (``dataLakeBasePublishInterval``, 1800 s in the wild). ``sensor`` is the only
  source of live readings such as ``roomTemperature`` — it is *not* in the shadow.
* ``commands/{export,force_schedule,reset_matter}`` — outbound actions.

The single ``users/{sub}/#`` subscription already covers all three, so every
payload is cached as it arrives (see :meth:`BaconMqttClient.raw_snapshot`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import os
import ssl
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, NamedTuple

import paho.mqtt.client as mqtt
from aiohttp import ClientError, ClientTimeout

from .const import (
    BACON_AP_TYPE,
    BACON_DEFAULT_REGION,
    BACON_DH_TYPE,
    BACON_HOST_TEMPLATE,
    BACON_MQTT_PORT,
    BACON_RAC_TYPE,
    BACON_USER_AGENT,
    BACON_WS_PATH,
)
from .exceptions import ApiError, AuthFailedError, MqttNotAuthorizedError

if TYPE_CHECKING:
    from aiohttp import ClientSession

_LOGGER = logging.getLogger(__name__)

# users/{sub}/devices/{serial}/{channel}/{rest…} — index of each field.
_TOPIC_USERS = 0
_TOPIC_SUB = 1
_TOPIC_SCOPE = 2
_TOPIC_SERIAL = 3
_TOPIC_CHANNEL = 4
_TOPIC_MIN_PARTS = 5
# users/{sub}/{channel}[/…] — the shortest topic still worth dispatching on.
_ACCOUNT_TOPIC_MIN_PARTS = 3

# Push-only channel: the subtopics whose latest payload is worth keeping.
_TOPICS_CHANNEL = "topics"
_TOPIC_SENSOR = "sensor"
_TOPIC_META = "meta"
_TOPIC_INFO = "info"

# Request/response channel: the device's three shadows. Only ``state`` is fanned
# out to shadow listeners; the others are read on demand.
_SHADOWS_CHANNEL = "shadows"
SHADOW_STATE = "state"
SHADOW_SCHEDULE = "schedule"
SHADOW_PACKAGE = "$package"

# ``topics/info.appliance.type`` prefixes per family, from the HomeCom Easy app's
# BaconDeviceModel name lists (6.0.0). Air purifiers: air_4000i, air_4001i_v2,
# Air 6000i … Dehumidifiers: dry_4000i_v2, dry_6000i_v2, dry_8000i_v2, Dry 6000i.
# ACs: ac_186i3, ae_700, cl_7000i, ui_midea_unknown, rac_midea_v2, climate_series.
# Any other type (bacon water heaters dhw_*/hpwh_*, water softeners aq_*/we_*/ws_*)
# is left to the package and state fallbacks.
_AP_APPLIANCE_PREFIXES = ("air_", "air ")
_DH_APPLIANCE_PREFIXES = ("dry_", "dry ")
_RAC_APPLIANCE_PREFIXES = (
    "ac_",
    "ae_",
    "cl_",
    "ui_",
    "rac_",
    "climate_series",
    "climate series",
)
# ``$package`` shadow keys name the firmware package: ``ap_blwp_v1`` on an
# Air 4000i, ``rac_midea_v1``/``rac_midea_v2`` on the ACs.
_AP_PACKAGE_PREFIX = "ap_"
_RAC_PACKAGE_PREFIX = "rac_"
# State-shadow fields only one family has. A dehumidifier also reports
# displayEnabled, so its fields are checked before the purifier's.
_DH_STATE_FIELDS = frozenset({"humiditySetpoint", "laundryModeTimestamp"})
_RAC_STATE_FIELDS = frozenset({"tempSetpoint", "vSwingEnabled", "hSwingEnabled"})
_AP_STATE_FIELDS = frozenset({"filterReset", "lightEnabled", "displayEnabled"})
# The purifier's manual-mode-only speed field and its timers.
AP_TIMER_FIELDS = frozenset({"onTimer", "offTimer"})
AP_MODE_MANUAL = "manual"
# Dehumidifier operating modes (HomeCom Easy 6.0.0 DehumidifierOperationMode).
DH_MODES: tuple[str, ...] = ("auto", "laundry", "night")
DH_FIELD_HUMIDITY_SETPOINT = "humiditySetpoint"
DH_FIELD_LAUNDRY_TIMESTAMP = "laundryModeTimestamp"

# Cap a single cached payload. ``schedules`` arrives gzip+base64 and a handful of
# devices would otherwise dominate a diagnostics dump.
_MAX_CACHED_PAYLOAD_CHARS = 20_000

_CREDENTIAL_REASON_CODES = frozenset({4, 5, 134, 135})
_CREDENTIAL_REASON_NAMES = frozenset(
    {"bad user name or password", "not authorized", "not authorised"}
)

ShadowListener = Callable[[dict[str, Any]], None]

#: ``(serial, channel_path, payload)`` for every message seen on the wildcard.
#: ``serial`` is ``None`` for account-level topics such as ``users/{sub}/commands/x``.
RawListener = Callable[[str | None, str, Any], None]


class ParsedTopic(NamedTuple):
    """A bacon topic split into the parts callers actually dispatch on."""

    serial: str | None
    """Device serial, or ``None`` for an account-level topic."""

    channel: str
    """``shadows``, ``topics``, ``commands`` — or ``""`` if unrecognised."""

    path: str
    """Everything after the channel, e.g. ``state/get/accepted`` or ``sensor``."""

    @property
    def channel_path(self) -> str:
        """``channel/path``, the key a message is cached and dispatched under.

        Includes the channel so ``topics/sensor`` can never collide with a
        same-named subtopic of ``shadows`` or ``commands``.
        """
        return f"{self.channel}/{self.path}" if self.path else self.channel


def parse_topic(topic: str) -> ParsedTopic | None:
    """Split a bacon MQTT topic, or return ``None`` if it is not one.

    Handles both the device form ``users/{sub}/devices/{serial}/{channel}/{rest}``
    and the account form ``users/{sub}/{channel}/{rest}`` (used by
    ``users/{sub}/commands/{command}``), so a subscription to ``users/{sub}/#``
    can be demultiplexed without raising on the shorter shape.
    """
    parts = topic.split("/")
    if len(parts) < _ACCOUNT_TOPIC_MIN_PARTS or parts[_TOPIC_USERS] != "users":
        return None
    is_device = len(parts) >= _TOPIC_MIN_PARTS and parts[_TOPIC_SCOPE] == "devices"
    if is_device:
        return ParsedTopic(
            parts[_TOPIC_SERIAL],
            parts[_TOPIC_CHANNEL],
            "/".join(parts[_TOPIC_CHANNEL + 1 :]),
        )
    # Account-level: users/{sub}/{channel}/{rest…}
    return ParsedTopic(None, parts[_TOPIC_SCOPE], "/".join(parts[_TOPIC_SCOPE + 1 :]))


def _decode_jwt_payload(token: str) -> dict[str, Any] | None:
    """Return the decoded payload of a JWT, or ``None`` if unparsable.

    The signature is not verified — these claims are only used to address the
    broker (``sub``) and to schedule a reconnect before the token expires.
    """
    try:
        payload_b64 = token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (IndexError, ValueError, binascii.Error, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def decode_jwt_sub(token: str) -> str | None:
    """Return the ``sub`` claim of a JWT access token, or ``None`` if unparsable."""
    payload = _decode_jwt_payload(token)
    if payload is None:
        return None
    sub = payload.get("sub")
    return str(sub) if sub is not None else None


def decode_jwt_exp(token: str) -> datetime | None:
    """Return the ``exp`` claim of a JWT access token as an aware UTC datetime."""
    payload = _decode_jwt_payload(token)
    if payload is None:
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return None
    try:
        return datetime.fromtimestamp(exp, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _is_credential_refusal(reason_code: Any) -> bool:
    """Return whether a refused CONNACK means the credentials were rejected.

    Covers MQTT 5 ``Bad user name or password`` (0x86) and ``Not authorized``
    (0x87) plus the MQTT 3.1.1 equivalents, by numeric code and by name.
    """
    value = getattr(reason_code, "value", reason_code)
    if isinstance(value, int) and value in _CREDENTIAL_REASON_CODES:
        return True
    return str(reason_code).strip().lower() in _CREDENTIAL_REASON_NAMES


def _refusal_error(reason_code: Any) -> ApiError:
    """Map a refused CONNACK reason code onto the exception to raise.

    A credential refusal becomes :class:`MqttNotAuthorizedError` — a transport
    failure the caller fixes by reconnecting with a rotated access token — and
    never :class:`AuthFailedError`, which would be read as a dead OAuth refresh
    token and trigger a pointless re-authentication.
    """
    message = f"Bacon MQTT connect refused: {reason_code}"
    if _is_credential_refusal(reason_code):
        return MqttNotAuthorizedError(message)
    return ApiError(message)


def generate_client_id() -> str:
    """Return a broker-acceptable 64-char hex MQTT client id."""
    return hashlib.sha256(os.urandom(16)).hexdigest()


_SERIAL_PREFIX_KEPT = 4


def mask_serial(serial: str) -> str:
    """Shorten a serial for logs and errors: devices stay distinguishable.

    A bacon serial is the device's identity on Bosch's backend, and logs end
    up pasted into public issues.
    """
    serial = str(serial)
    if len(serial) <= _SERIAL_PREFIX_KEPT:
        return "***"
    return f"{serial[:_SERIAL_PREFIX_KEPT]}***"


def bacon_host(service: str, region: str = BACON_DEFAULT_REGION) -> str:
    """Build a bacon backend hostname for ``service`` in ``region``."""
    return BACON_HOST_TEMPLATE.format(service=service, region=region)


async def async_get_bacon_devices(
    session: ClientSession, token: str, region: str = BACON_DEFAULT_REGION
) -> list[dict[str, Any]]:
    """Discover Matter/Bacon-commissioned devices for the logged-in user.

    Returns a list of ``{"deviceId": <serial>, "deviceType": "bacon_rac"}`` dicts,
    mirroring the shape used by :meth:`HomeComAlt.async_get_devices`.
    """
    url = f"https://{bacon_host('claiming', region)}/v1/users/self/devices"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": BACON_USER_AGENT,
    }
    async with session.get(url, headers=headers) as resp:
        if resp.status == HTTPStatus.UNAUTHORIZED:
            raise AuthFailedError("Bacon claim request unauthorized")
        if resp.status != HTTPStatus.OK:
            raise ApiError(f"Bacon claim request failed: {resp.status}")
        serials = await resp.json()
    if not isinstance(serials, list):
        return []
    return [{"deviceId": str(s), "deviceType": BACON_RAC_TYPE} for s in serials]


# --- History service (GraphQL) -----------------------------------------------
# The device's data-lake topics (RAC_EMON, RAC_EXTENDED; ``features.history``
# in topics/meta) never reach the MQTT subscription: the backend stores them and
# the HomeCom app reads them back over AWS AppSync at
# https://history.{region}.bacon.bosch-tt-cw.com/graphql
# (BaconEndpoints.historyService, ConsumptionsDataSourceImpl). The bearer token is
# the same SingleKey access token the broker takes; its audience includes
# ``bacon``. Ownership is checked per serial after authentication: someone else's
# serial comes back as a ``PermissionError`` in ``errors`` with HTTP 200.
BACON_HISTORY_PATH = "/graphql"
# Rows of the extended record are looked for in this window. The device publishes
# every ``dataLakeExtendedPublishInterval`` (1800 s in the wild), so two hours
# holds several; a unit that has published nothing for that long has no current
# reading to show.
BACON_HISTORY_EXTENDED_WINDOW = 2 * 60 * 60
_BACON_HISTORY_EXTENDED_LIMIT = 100
_BACON_HISTORY_TIMEOUT = 30

RAC_EMON_FIELDS: tuple[str, ...] = (
    "totalElectricalEnergyConsumptionHeat",
    "totalElectricalEnergyConsumptionCool",
    "totalElectricalEnergyConsumptionDry",
    "totalElectricalEnergyConsumptionFan",
    "totalThermalEnergyOutputHeat",
    "totalThermalEnergyOutputCool",
)
RAC_EXTENDED_FIELDS: tuple[str, ...] = (
    "currentRealTimePower",
    "currentPower",
    "totalPowerConsumed",
    "totalRunPower",
    "outdoorTemp",
    "humidity",
    "compFreq",
    "oduRunCurrent",
    "oduInputVoltage",
    "evaporatorTemp",
    "condenserTemp",
    "compDischargeTemp",
    "indoorFanSpeed",
    "outdoorFanSpeed",
    "electronicEXV",
    "numberOfRestarts",
    "setTempWithComp",
)

# ``emon`` is the app's own lifetime-totals query (getAdditionalInformation):
# the latest cumulative counters, whatever their age. ``extended`` has no app
# query; it lists the raw rows of the window and the newest one is kept, so the
# row order the service uses does not matter.
_RAC_HISTORY_QUERY = (
    "query racHistory($serialNumbers: [ID!]!, $serialNumber: ID!, "
    "$now: AWSTimestamp!, $since: AWSTimestamp!, $limit: Int) { "
    "emon: cumulateRacEmonRecords(serialNumbers: $serialNumbers, "
    "timestamp: { between: [0, $now] timeZoneOffset: 0 firstDayOfWeek: MONDAY }, "
    "interval: YEARLY, transformation: LATEST, groupFunction: SUM, limit: 1) "
    "{ items { timestamp " + " ".join(RAC_EMON_FIELDS) + " } } "
    "extended: listRacExtendedRecords(serialNumber: $serialNumber, "
    "timestamp: { gt: $since }, limit: $limit) "
    "{ items { timestamp " + " ".join(RAC_EXTENDED_FIELDS) + " } } }"
)


def _latest_item(node: Any) -> dict[str, Any] | None:
    """Return the item with the highest ``timestamp`` of a GraphQL list node."""
    items = node.get("items") if isinstance(node, dict) else None
    rows = [
        item
        for item in items or []
        if isinstance(item, dict) and isinstance(item.get("timestamp"), int)
    ]
    return max(rows, key=lambda item: item["timestamp"]) if rows else None


def _error_types(errors: Any) -> list[Any] | str:
    """Return the GraphQL error types, without their serial-bearing messages."""
    if isinstance(errors, list):
        return [e.get("errorType") if isinstance(e, dict) else "?" for e in errors]
    return type(errors).__name__


async def async_get_rac_history(
    session: ClientSession,
    token: str,
    serial: str,
    region: str = BACON_DEFAULT_REGION,
    *,
    now: int | None = None,
) -> dict[str, dict[str, Any] | None]:
    """Read a bacon AC's energy totals and newest extended record.

    Returns ``{"emon": {...} | None, "extended": {...} | None}``. ``emon`` holds
    the lifetime counters (kWh); ``extended`` the newest row of the last
    :data:`BACON_HISTORY_EXTENDED_WINDOW` seconds (``currentRealTimePower`` in
    W, ``outdoorTemp``, ``compFreq`` …). Either is ``None`` when the service has
    nothing for it, including a serial the account may not read.

    Best effort by design: every failure, a 401 included, is an
    :class:`ApiError`, never :class:`AuthFailedError`. Whether the session is
    still valid is the broker's and the token endpoint's call, not this one's.
    """
    now = int(time.time()) if now is None else now
    body = {
        "operationName": "racHistory",
        "query": _RAC_HISTORY_QUERY,
        "variables": {
            "serialNumbers": [serial],
            "serialNumber": serial,
            "now": now,
            "since": now - BACON_HISTORY_EXTENDED_WINDOW,
            "limit": _BACON_HISTORY_EXTENDED_LIMIT,
        },
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": BACON_USER_AGENT,
    }
    url = f"https://{bacon_host('history', region)}{BACON_HISTORY_PATH}"
    try:
        async with session.post(
            url,
            json=body,
            headers=headers,
            timeout=ClientTimeout(total=_BACON_HISTORY_TIMEOUT),
        ) as resp:
            if resp.status != HTTPStatus.OK:
                raise ApiError(f"Bacon history request failed: {resp.status}")
            payload = await resp.json(content_type=None)
    except (ClientError, TimeoutError, ValueError) as err:
        raise ApiError(f"Bacon history request failed: {err}") from err
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        errors = payload.get("errors") if isinstance(payload, dict) else payload
        raise ApiError(f"Bacon history query failed: {_error_types(errors)}")
    # Only the path and type: the service's messages name the serial number.
    for error in payload.get("errors") or []:
        if isinstance(error, dict):
            _LOGGER.debug(
                "Bacon history %s: %s", error.get("path"), error.get("errorType")
            )
    data = payload["data"]
    return {
        "emon": _latest_item(data.get("emon")),
        "extended": _latest_item(data.get("extended")),
    }


class BaconMqttClient:
    """Shared MQTT device-shadow client for all bacon devices of a config entry.

    A single connection serves every device; state reads are request/response and
    live changes are pushed to per-serial listeners. paho's network loop runs in
    its own thread; all results are marshalled back onto the asyncio loop that
    called :meth:`async_connect`.

    Reconnection is owned by the **caller**, not by paho: the MQTT password is
    the access token, so paho's automatic reconnect would keep re-presenting a
    credential the broker has already refused. See :meth:`token_expires_at` for
    scheduling a reconnect before that happens.
    """

    def __init__(
        self, client_id: str | None = None, region: str = BACON_DEFAULT_REGION
    ) -> None:
        """Initialize the client. ``client_id`` should be stable per HA install."""
        self._client_id = client_id or generate_client_id()
        self._broker_host = bacon_host("broker", region)
        self._client: mqtt.Client | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._sub: str | None = None
        self._token: str | None = None
        self._connected = asyncio.Event()
        self._connect_done = asyncio.Event()
        self._connect_rc: Any = None
        # One pending read per (serial, shadow): a device has several shadows
        # (state, schedule, $package) and a reply must only answer its own.
        self._get_futures: dict[tuple[str, str], asyncio.Future] = {}
        self._listeners: dict[str, list[ShadowListener]] = {}
        self._raw_listeners: list[RawListener] = []
        # (serial, channel_path) -> {"payload": ..., "received_at": ...}. One
        # entry per key: only the newest payload of each topic is of interest,
        # and for a push-only channel its age matters as much as its content.
        self._raw: dict[tuple[str | None, str], dict[str, Any]] = {}
        # Guards ``_raw``: written on paho's network thread (``_cache_raw``) and
        # read from the event loop (``raw_snapshot``/``get_topic``). Without it a
        # snapshot taken mid-publish raises "dictionary changed size".
        self._raw_lock = threading.Lock()

    @property
    def client_id(self) -> str:
        """Return the MQTT client id (persist this to keep it stable)."""
        return self._client_id

    @property
    def is_connected(self) -> bool:
        """Return whether the MQTT session is currently up."""
        return self._connected.is_set()

    @property
    def token_expires_at(self) -> datetime | None:
        """Return when the token of the current session expires (UTC).

        ``None`` if no token has been presented yet or it carries no usable
        ``exp`` claim. The broker keeps the session only as long as the access
        token it was opened with is valid, so a caller wanting an uninterrupted
        session must reconnect with a fresh token before this moment.
        """
        return decode_jwt_exp(self._token) if self._token else None

    def register_listener(self, serial: str, callback: ShadowListener) -> None:
        """Register a callback invoked (on the asyncio loop) on shadow updates."""
        self._listeners.setdefault(serial, []).append(callback)

    def register_raw_listener(self, callback: RawListener) -> None:
        """Register a callback invoked (on the asyncio loop) for *every* message.

        Called as ``callback(serial, channel_path, payload)``. Intended for
        diagnostics and for capturing channels this library does not model yet;
        :meth:`register_listener` remains the way to follow a device's shadow.
        """
        self._raw_listeners.append(callback)

    def remove_raw_listener(self, callback: RawListener) -> None:
        """Unregister a raw listener. Silent if it was never registered.

        Lets a caller capture over a bounded window without leaking a callback
        when the window ends — or when it ends by being cancelled.
        """
        with suppress(ValueError):
            self._raw_listeners.remove(callback)

    def raw_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return every cached payload, keyed ``"{serial}/{channel_path}"``.

        JSON-serialisable, for a diagnostics dump. Each value is
        ``{"payload": ..., "received_at": <ISO 8601>}``. Account-level topics use
        ``"-"`` in place of a serial.

        The caller is responsible for redaction: the ``users/{sub}/#``
        subscription also carries other devices on the account and the
        sharing/claim traffic, and ``topics/info`` includes Matter onboarding
        secrets.
        """
        with self._raw_lock:
            items = list(self._raw.items())
        return {
            f"{serial or '-'}/{path}": {
                "payload": entry["payload"],
                "received_at": entry["received_at"].isoformat(),
            }
            for (serial, path), entry in sorted(
                items, key=lambda item: (item[0][0] or "", item[0][1])
            )
        }

    def get_topic(self, serial: str, subtopic: str) -> Any | None:
        """Return the last payload cached for ``topics/{subtopic}`` of ``serial``.

        A pure cache read. ``topics/*`` is **push only** — there is no request
        verb for it anywhere in the protocol — so this returns ``None`` until the
        device has published, and must never be turned into a publish.
        """
        with self._raw_lock:
            entry = self._raw.get((serial, f"{_TOPICS_CHANNEL}/{subtopic}"))
        return entry["payload"] if entry else None

    def get_sensor(self, serial: str) -> dict[str, Any] | None:
        """Return the newest ``topics/sensor`` reading for ``serial``.

        The payload is ``{"deviceType": …, "items": [ … ]}``; the last item is
        returned, which for a RAC carries ``roomTemperature`` — the live room
        temperature that is absent from the shadow. ``None`` if nothing has been
        published yet (expect up to ``dataLakeBasePublishInterval`` of silence,
        and nothing at all straight after a reconnect).
        """
        payload = self.get_topic(serial, _TOPIC_SENSOR)
        if not isinstance(payload, dict):
            return None
        items = payload.get("items")
        if not isinstance(items, list) or not items:
            return None
        latest = items[-1]
        return latest if isinstance(latest, dict) else None

    def get_metadata(self, serial: str) -> dict[str, Any] | None:
        """Return the newest ``topics/meta`` payload for ``serial``.

        Typed capability metadata: string fields carry ``{"enum": [...]}``, float
        fields ``{"min": …, "max": …, "unit": …}``, all of them ``"ro"``. Lets a
        caller derive a device's real modes and bounds instead of hardcoding them.
        """
        payload = self.get_topic(serial, _TOPIC_META)
        return payload if isinstance(payload, dict) else None

    def get_info(self, serial: str) -> dict[str, Any] | None:
        """Return the newest ``topics/info`` payload for ``serial``.

        Identity and health: ``online``, ``firmwareVersion``, ``hardwareVersion``,
        ``signalStrength``, ``displayCode``, ``errorClass`` — plus Matter
        commissioning fields, which are secrets and must not be logged.
        """
        payload = self.get_topic(serial, _TOPIC_INFO)
        return payload if isinstance(payload, dict) else None

    async def async_wait_for_topic(
        self,
        serial: str,
        subtopic: str,
        timeout: float = 3.0,  # noqa: ASYNC109 - bounded wait is the whole point
    ) -> Any | None:
        """Return ``topics/{subtopic}`` of ``serial``, waiting briefly if unseen.

        ``topics/*`` cannot be requested, but the broker retains the newest
        payload of each, so right after (re)connecting it lands within tens of
        milliseconds of the subscription. This waits that out instead of racing
        it. Returns ``None`` when nothing arrives within ``timeout``.
        """
        cached = self.get_topic(serial, subtopic)
        if cached is not None:
            return cached
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        wanted = f"{_TOPICS_CHANNEL}/{subtopic}"

        def _listener(msg_serial: str | None, path: str, payload: Any) -> None:
            if msg_serial == serial and path == wanted and not future.done():
                future.set_result(payload)

        self.register_raw_listener(_listener)
        try:
            return await asyncio.wait_for(future, timeout=timeout)
        except TimeoutError:
            return None
        finally:
            self.remove_raw_listener(_listener)

    def get_package(self, serial: str) -> dict[str, Any] | None:
        """Return the reported ``$package`` shadow for ``serial``, if cached.

        A ``{"<package>": {"version": …, "attributes": …}}`` map whose key names
        the firmware package (``ap_blwp_v1``, ``rac_midea_v1`` …). Populated by
        :meth:`async_get_shadow` or by the device publishing it; a pure cache read.
        """
        with self._raw_lock:
            entry = self._raw.get(
                (serial, f"{_SHADOWS_CHANNEL}/{SHADOW_PACKAGE}/get/accepted")
            )
        payload = entry["payload"] if entry else None
        if not isinstance(payload, dict):
            return None
        reported = (payload.get("state") or {}).get("reported")
        return reported if isinstance(reported, dict) else None

    async def async_connect(self, token: str, sub: str) -> None:
        """(Re)connect to the broker with a fresh token. Idempotent.

        Raises :class:`MqttNotAuthorizedError` when the broker refuses the
        credentials (i.e. the access token has expired) and :class:`ApiError` for
        any other refusal or a timeout.
        """
        self._loop = asyncio.get_running_loop()
        self._sub = sub
        self._token = token
        await self.async_disconnect()

        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=self._client_id,
            protocol=mqtt.MQTTv5,
            transport="websockets",
            # Never let paho re-dial on its own: the stored password is the
            # access token, so an automatic retry would replay a credential the
            # broker has already refused, producing "Not authorized" bursts.
            reconnect_on_failure=False,
        )
        client.ws_set_options(
            path=BACON_WS_PATH,
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": BACON_USER_AGENT,
            },
        )
        client.username_pw_set(sub, token)
        # Build the SSL context off the event loop: loading the system trust
        # store is blocking I/O (HA flags paho's tls_set() otherwise).
        ssl_context = await self._loop.run_in_executor(None, ssl.create_default_context)
        client.tls_set_context(ssl_context)
        client.on_connect = self._on_connect
        client.on_message = self._on_message
        client.on_disconnect = self._on_disconnect

        self._client = client
        self._connected.clear()
        self._connect_done.clear()
        self._connect_rc = None

        try:
            await self._loop.run_in_executor(
                None,
                lambda: client.connect(
                    self._broker_host, BACON_MQTT_PORT, keepalive=60
                ),
            )
        except OSError as err:
            raise ApiError(f"Bacon MQTT connect failed: {err}") from err
        client.loop_start()

        try:
            await asyncio.wait_for(self._connect_done.wait(), timeout=15)
        except TimeoutError as err:
            reason_code = self._connect_rc
            await self.async_disconnect()
            if reason_code in (0, None):
                raise ApiError("Timed out connecting to bacon MQTT broker") from err
            raise _refusal_error(reason_code) from err
        if self._connected.is_set():
            return
        # CONNACK arrived but was a refusal; _on_connect woke us straight away.
        reason_code = self._connect_rc
        await self.async_disconnect()
        raise _refusal_error(reason_code)

    async def async_disconnect(self) -> None:
        """Tear down the current MQTT connection if any."""
        client = self._client
        self._client = None
        self._connected.clear()
        if client is None:
            return

        def _stop() -> None:
            try:
                client.loop_stop()
                client.disconnect()
            except Exception:  # best-effort teardown
                _LOGGER.debug("Ignoring bacon MQTT teardown error", exc_info=True)

        if self._loop is not None:
            await self._loop.run_in_executor(None, _stop)
        else:
            _stop()

    async def async_get_state(
        self,
        serial: str,
        timeout: float = 10.0,  # noqa: ASYNC109 - public API mirrors other device reads
    ) -> dict[str, Any]:
        """Request the current ``state`` shadow for ``serial`` and await the reply.

        Returns ``{"reported": {...}, "desired": {...}}``.
        """
        return await self.async_get_shadow(serial, SHADOW_STATE, timeout=timeout)

    async def async_get_shadow(
        self,
        serial: str,
        shadow: str = SHADOW_STATE,
        timeout: float = 10.0,  # noqa: ASYNC109 - public API mirrors other device reads
    ) -> dict[str, Any]:
        """Request one of the device's shadows and await the reply.

        ``shadow`` is ``state`` (the controls), ``schedule`` or ``$package`` (the
        installed firmware package, which also tells an air purifier from an
        AC). Returns ``{"reported": {...}, "desired": {...}}``.
        """
        if self._client is None:
            raise ApiError("Bacon MQTT client not connected")
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        self._get_futures[serial, shadow] = future
        self._client.publish(self._shadow_topic(serial, "get", shadow), "")
        try:
            return await asyncio.wait_for(future, timeout=timeout)
        except TimeoutError as err:
            self._get_futures.pop((serial, shadow), None)
            raise ApiError(
                f"Timed out reading {shadow} shadow for {mask_serial(serial)}"
            ) from err

    async def async_set_desired(self, serial: str, desired: dict[str, Any]) -> None:
        """Publish a partial ``desired`` shadow update for ``serial``."""
        if self._client is None:
            raise ApiError("Bacon MQTT client not connected")
        payload = json.dumps({"state": {"desired": desired}})
        self._client.publish(self._shadow_topic(serial, "update"), payload)

    def _shadow_topic(
        self, serial: str, suffix: str, shadow: str = SHADOW_STATE
    ) -> str:
        return (
            f"users/{self._sub}/devices/{serial}/{_SHADOWS_CHANNEL}/{shadow}/{suffix}"
        )

    # -- paho callbacks (run on paho's network thread) --------------------------

    def _on_connect(
        self,
        client: mqtt.Client,
        userdata: Any,
        flags: Any,
        reason_code: Any,
        properties: Any = None,
    ) -> None:
        rc = getattr(reason_code, "value", reason_code)
        self._connect_rc = reason_code
        if str(reason_code) not in ("Success", "0") and rc != 0:
            _LOGGER.error("Bacon MQTT connection refused: %s", reason_code)
            # Wake async_connect now instead of leaving it to time out: it
            # classifies the reason code and reports a transport-credential
            # refusal separately from any other failure. Auto-reconnect is off,
            # so paho's network thread simply winds down after this.
            self._signal_connect_done()
            return
        # The app subscribes to the whole user namespace; do the same so any
        # device's shadow get/update replies are delivered. The broker uses clean
        # start, so this has to be re-issued on every (re)connect.
        client.subscribe(f"users/{self._sub}/#")
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._connected.set)
        self._signal_connect_done()

    def _signal_connect_done(self) -> None:
        """Tell a waiting :meth:`async_connect` that the CONNACK has landed."""
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._connect_done.set)

    def _on_disconnect(
        self,
        client: mqtt.Client,
        userdata: Any,
        flags: Any,
        reason_code: Any,
        properties: Any = None,
    ) -> None:
        _LOGGER.debug("Bacon MQTT disconnected: %s", reason_code)
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._connected.clear)

    def _on_message(
        self, client: mqtt.Client, userdata: Any, msg: mqtt.MQTTMessage
    ) -> None:
        topic = msg.topic
        parsed = parse_topic(topic)
        if parsed is None:
            return
        try:
            payload = json.loads(msg.payload.decode()) if msg.payload else {}
        except (ValueError, UnicodeDecodeError):
            # Keep the undecodable body: knowing a topic fired, and roughly what
            # it carried, is worth more than dropping it silently.
            payload = self._undecodable_payload(msg.payload)

        self._cache_raw(parsed, payload)
        self._notify_raw(parsed, payload)

        if parsed.channel == _SHADOWS_CHANNEL and parsed.serial is not None:
            self._handle_shadow(parsed.serial, parsed.path, payload)

    def _handle_shadow(self, serial: str, path: str, payload: Any) -> None:
        """Resolve a pending get and fan a shadow change out to its listeners.

        Each shadow answers only its own read: the wildcard subscription delivers
        the ``state``, ``schedule`` and ``$package`` shadows of the same device,
        and matching on the ``get/accepted`` suffix alone let whichever replied
        first answer a pending *state* read with the wrong document (hass#203).
        Only the ``state`` shadow is fanned out to shadow listeners; the others
        are still cached and handed to raw listeners.
        """
        shadow, _, verb = path.partition("/")
        if verb == "get/rejected":
            exc = ApiError(f"{shadow} shadow get rejected for {mask_serial(serial)}")
            self._resolve_get(serial, shadow, exc=exc)
            return

        is_get = verb == "get/accepted"
        is_update = verb == "update/accepted"
        if not (is_get or is_update):
            return

        state = payload.get("state", {}) if isinstance(payload, dict) else {}
        result = {
            "reported": state.get("reported", {}) or {},
            "desired": state.get("desired", {}) or {},
        }
        # Only a get/accepted answers a pending read; update/accepted (deltas,
        # keep-alives) must not resolve an in-flight get with partial state.
        if is_get:
            self._resolve_get(serial, shadow, result=result)
        if shadow != SHADOW_STATE:
            return
        for callback in self._listeners.get(serial, []):
            if self._loop is not None:
                self._loop.call_soon_threadsafe(callback, result)

    @staticmethod
    def _undecodable_payload(raw: bytes) -> dict[str, str]:
        """Describe a body that is not JSON, without letting it grow unbounded."""
        text = raw.decode(errors="replace")[:_MAX_CACHED_PAYLOAD_CHARS]
        return {"__raw__": text}

    def _cache_raw(self, parsed: ParsedTopic, payload: Any) -> None:
        """Keep the newest payload per topic, size-capped."""
        entry = {
            "payload": self._cap(payload),
            "received_at": datetime.now(UTC),
        }
        with self._raw_lock:
            self._raw[parsed.serial, parsed.channel_path] = entry

    @classmethod
    def _cap(cls, payload: Any) -> Any:
        """Replace an oversized payload with a marker of its size.

        ``schedules`` is gzip+base64 and a few devices would otherwise dominate a
        diagnostics dump.
        """
        if isinstance(payload, str) and len(payload) > _MAX_CACHED_PAYLOAD_CHARS:
            return {"__truncated__": len(payload)}
        if isinstance(payload, dict):
            return {key: cls._cap(value) for key, value in payload.items()}
        if isinstance(payload, list):
            return [cls._cap(item) for item in payload]
        return payload

    def _notify_raw(self, parsed: ParsedTopic, payload: Any) -> None:
        """Hand every message to the raw listeners, on the asyncio loop."""
        if self._loop is None:
            return
        for callback in self._raw_listeners:
            self._loop.call_soon_threadsafe(
                callback, parsed.serial, parsed.channel_path, payload
            )

    def _resolve_get(
        self,
        serial: str,
        shadow: str,
        result: dict | None = None,
        exc: Exception | None = None,
    ) -> None:
        future = self._get_futures.pop((serial, shadow), None)
        if future is None or self._loop is None or future.done():
            return
        if exc is not None:
            self._loop.call_soon_threadsafe(future.set_exception, exc)
        else:
            self._loop.call_soon_threadsafe(future.set_result, result)


def classify_bacon_device(
    info: dict[str, Any] | None = None,
    package: dict[str, Any] | None = None,
    reported: dict[str, Any] | None = None,
) -> str | None:
    """Tell an AC, an air purifier and a dehumidifier apart from what was seen.

    The claiming endpoint returns bare serials, so the family is decided the way
    the HomeCom Easy app does it — from ``topics/info.appliance.type`` matched by
    prefix (``air_4000i``, ``dry_6000i_v2``, ``cl_7000i`` …) — with two fallbacks
    for a device whose retained info has not arrived or names a type outside the
    known families: the ``$package`` shadow's package name (``ap_blwp_v1`` vs
    ``rac_midea_v1``) and, last, fields only one family has in its state shadow.
    Returns ``None`` when nothing given is conclusive.
    """
    return (
        _classify_by_appliance(info)
        or _classify_by_package(package)
        or _classify_by_state(reported)
    )


def _classify_by_appliance(info: dict[str, Any] | None) -> str | None:
    appliance = (info or {}).get("appliance")
    appliance_type = appliance.get("type") if isinstance(appliance, dict) else None
    if not isinstance(appliance_type, str) or not appliance_type.strip():
        return None
    lowered = appliance_type.strip().lower()
    if lowered.startswith(_AP_APPLIANCE_PREFIXES):
        return BACON_AP_TYPE
    if lowered.startswith(_DH_APPLIANCE_PREFIXES):
        return BACON_DH_TYPE
    if lowered.startswith(_RAC_APPLIANCE_PREFIXES):
        return BACON_RAC_TYPE
    return None


def _appliance_type(info: dict[str, Any] | None) -> str | None:
    appliance = (info or {}).get("appliance")
    appliance_type = appliance.get("type") if isinstance(appliance, dict) else None
    return appliance_type if isinstance(appliance_type, str) else None


def _classify_by_package(package: dict[str, Any] | None) -> str | None:
    for name in package or {}:
        lowered = str(name).lower()
        if lowered.startswith(_AP_PACKAGE_PREFIX):
            return BACON_AP_TYPE
        if lowered.startswith(_RAC_PACKAGE_PREFIX):
            return BACON_RAC_TYPE
    return None


def _classify_by_state(reported: dict[str, Any] | None) -> str | None:
    fields = set(reported or {})
    if fields & _DH_STATE_FIELDS:
        return BACON_DH_TYPE
    if fields & _RAC_STATE_FIELDS:
        return BACON_RAC_TYPE
    if fields & _AP_STATE_FIELDS:
        return BACON_AP_TYPE
    return None


async def async_classify_bacon_device(
    client: BaconMqttClient,
    serial: str,
    *,
    info_timeout: float = 3.0,
    shadow_timeout: float = 5.0,
) -> str:
    """Return the bacon device type of ``serial`` (rac, ap or dh).

    Reads, in order, the retained ``topics/info`` (waiting ``info_timeout`` for
    it to land after a fresh connect), the ``$package`` shadow and the ``state``
    shadow, stopping at the first that is conclusive. Falls back to
    ``bacon_rac`` — the only type that existed before purifiers were supported —
    so a device that answers nothing, or an appliance family this library does
    not support yet, is set up the way it always was.
    """
    info = await client.async_wait_for_topic(serial, _TOPIC_INFO, timeout=info_timeout)
    device_type = classify_bacon_device(info=info)
    if device_type is not None:
        return device_type
    appliance_type = _appliance_type(info)
    if appliance_type:
        # The type only, never the serial: it names the model, not the unit.
        _LOGGER.debug("Unknown bacon appliance type %r", appliance_type)

    package: dict[str, Any] | None = client.get_package(serial)
    if package is None:
        try:
            shadow = await client.async_get_shadow(
                serial, SHADOW_PACKAGE, timeout=shadow_timeout
            )
            package = shadow.get("reported")
        except ApiError:
            package = None
    device_type = classify_bacon_device(package=package)
    if device_type is not None:
        return device_type

    try:
        state = await client.async_get_state(serial, timeout=shadow_timeout)
    except ApiError:
        return BACON_RAC_TYPE
    return classify_bacon_device(reported=state.get("reported")) or BACON_RAC_TYPE


class HomeComBaconDevice:
    """Per-device facade over a shared :class:`BaconMqttClient`.

    Common to every bacon family: the shadow read, the push-only topics and the
    ``powerEnabled``/``opMode``/``*Enabled`` writes. :class:`HomeComBaconRac`,
    :class:`HomeComBaconAp` and :class:`HomeComBaconDh` add the controls specific
    to each appliance.
    """

    device_type: str = BACON_RAC_TYPE

    def __init__(self, client: BaconMqttClient, serial: str) -> None:
        """Bind a single serial to the shared MQTT client."""
        self._client = client
        self.device_id = serial

    async def async_update(self) -> dict[str, Any]:
        """Return the current shadow (``{"reported": ..., "desired": ...}``)."""
        return await self._client.async_get_state(self.device_id)

    @property
    def sensor(self) -> dict[str, Any] | None:
        """Latest ``topics/sensor`` reading, e.g. ``{"roomTemperature": 24.5}``.

        ``None`` until the device pushes one — this channel cannot be polled.
        """
        return self._client.get_sensor(self.device_id)

    @property
    def metadata(self) -> dict[str, Any] | None:
        """Latest ``topics/meta`` payload (capability metadata), if seen."""
        return self._client.get_metadata(self.device_id)

    @property
    def info(self) -> dict[str, Any] | None:
        """Latest ``topics/info`` payload (identity and health), if seen."""
        return self._client.get_info(self.device_id)

    async def async_set_power(self, on: bool, mode: str | None = None) -> None:
        """Turn the unit on/off, optionally also setting the operating mode."""
        desired: dict[str, Any] = {"powerEnabled": bool(on)}
        if on and mode:
            desired["opMode"] = mode
        await self._client.async_set_desired(self.device_id, desired)

    async def async_set_mode(self, mode: str) -> None:
        """Set the operating mode (``opMode``); the allowed values are per family."""
        await self._client.async_set_desired(self.device_id, {"opMode": mode})

    async def async_set_feature(self, field: str, enabled: bool) -> None:
        """Enable/disable a boolean ``*Enabled`` field, e.g. ``ionizerEnabled``.

        Whether the device currently accepts a given field is mode-dependent and
        advertised via the per-field ``ro`` flag in ``topics/meta``; this only
        publishes the desired state and does not itself check writability.
        """
        await self._client.async_set_desired(self.device_id, {field: bool(enabled)})


class HomeComBaconRac(HomeComBaconDevice):
    """A Matter-commissioned RAC air conditioner (Climate 3000i…7000i)."""

    device_type = BACON_RAC_TYPE

    async def async_set_mode(self, mode: str) -> None:
        """Set the operating mode (cool/heat/auto/dry/fan)."""
        await super().async_set_mode(mode)

    async def async_set_temperature(self, value: int) -> None:
        """Set the target temperature (°C, integer)."""
        await self._client.async_set_desired(
            self.device_id, {"tempSetpoint": int(value)}
        )

    async def async_set_fan(self, fan: str) -> None:
        """Set the fan speed (auto/quiet/low/medium/high/turbo)."""
        await self._client.async_set_desired(self.device_id, {"fanSpeed": fan})

    async def async_set_swing(
        self, horizontal: bool | None = None, vertical: bool | None = None
    ) -> None:
        """Enable/disable horizontal and/or vertical swing."""
        desired: dict[str, Any] = {}
        if horizontal is not None:
            desired["hSwingEnabled"] = bool(horizontal)
        if vertical is not None:
            desired["vSwingEnabled"] = bool(vertical)
        if desired:
            await self._client.async_set_desired(self.device_id, desired)


class HomeComBaconAp(HomeComBaconDevice):
    """A Matter-commissioned air purifier (Air 4000i and relatives).

    State shadow (HomeCom Easy 4.0.0, Air 4000i): ``powerEnabled``, ``opMode``
    (``auto``/``manual``/``silent``), ``fanSpeed`` (int, 1..3 per
    ``topics/meta``), ``childLockEnabled``, ``lightEnabled``, ``displayEnabled``,
    ``onTimer``/``offTimer`` (minutes, 0..720 step 60) and ``filterReset``.
    Readings — ``airQuality`` (1 good … 4 bad), ``pm2_5`` (µg/m³) and
    ``filterCapacity`` (%) — come on the push-only ``topics/sensor`` channel.
    """

    device_type = BACON_AP_TYPE

    async def async_set_mode(self, mode: str) -> None:
        """Set the operating mode (auto/manual/silent)."""
        await super().async_set_mode(mode)

    async def async_set_fan_speed(self, speed: int, *, power_on: bool = False) -> None:
        """Set a manual fan speed.

        The app only offers the speed selector in ``manual`` mode and the device
        advertises ``fanSpeed`` as schedulable only together with ``manual``, so
        the mode is written alongside the speed. ``power_on`` also sets
        ``powerEnabled`` for a unit that is currently off.
        """
        desired: dict[str, Any] = {"opMode": AP_MODE_MANUAL, "fanSpeed": int(speed)}
        if power_on:
            desired["powerEnabled"] = True
        await self._client.async_set_desired(self.device_id, desired)

    async def async_set_timer(self, field: str, minutes: int) -> None:
        """Set ``onTimer`` or ``offTimer`` — a duration in minutes, 0 cancels."""
        if field not in AP_TIMER_FIELDS:
            raise ValueError(f"{field} is not a timer field")
        await self._client.async_set_desired(self.device_id, {field: int(minutes)})

    async def async_reset_filter(self) -> None:
        """Write ``filterReset`` to acknowledge a filter change.

        The HomeCom Easy app never writes this field — its filter-replacement
        screen is purely instructional — so whether the device resets
        ``filterCapacity`` and clears the flag on its own is unverified.
        """
        await self._client.async_set_desired(self.device_id, {"filterReset": True})


class HomeComBaconDh(HomeComBaconDevice):
    """A Matter-commissioned dehumidifier (Dry 4000i/6000i/8000i).

    State shadow (HomeCom Easy 6.0.0, BaconDehumidifierState): ``powerEnabled``,
    ``opMode`` (``auto``/``laundry``/``night``), ``humiditySetpoint`` (%, bounds
    in ``topics/meta``), ``childLockEnabled``, ``displayEnabled``,
    ``laundryModeTimestamp`` (when laundry drying stops; 0 = until switched
    off), ``onTimestamp``/``offTimestamp`` and ``customTitle``. Readings come on
    ``topics/sensor``: ``relHumidity`` (%), ``roomTemperature`` (°C),
    ``waterTankFull``, ``defrostingActive``, ``condensatePumpRunning`` and
    ``idleState`` (the target humidity is reached). There is no fan speed.

    The app writes one field per update, so these setters do too; power and
    mode go through the inherited :meth:`async_set_power`/:meth:`async_set_mode`
    and the child lock through :meth:`async_set_feature`.
    """

    device_type = BACON_DH_TYPE

    def __init__(
        self,
        client: BaconMqttClient,
        serial: str,
        *,
        now: Callable[[], float] = time.time,
    ) -> None:
        """Bind a single serial to the shared MQTT client."""
        super().__init__(client, serial)
        self._now = now

    async def async_set_mode(self, mode: str) -> None:
        """Set the operating mode (auto/laundry/night)."""
        await super().async_set_mode(mode)

    async def async_set_humidity(self, percent: int) -> None:
        """Set the target humidity (%).

        The device advertises the allowed range and step in ``topics/meta``;
        checking a value against them is left to the caller, which has the
        metadata.
        """
        await self._client.async_set_desired(
            self.device_id, {DH_FIELD_HUMIDITY_SETPOINT: int(percent)}
        )

    async def async_set_laundry_timer(self, hours: int) -> None:
        """Stop laundry drying after ``hours``, or 0 to keep it running.

        The app writes the end time, now plus the chosen hours, as an epoch
        timestamp, and 0 for "constant" laundry drying.
        """
        hours = int(hours)
        if hours < 0:
            raise ValueError("The laundry timer cannot be negative")
        end = int(self._now()) + hours * 3600 if hours else 0
        await self._client.async_set_desired(
            self.device_id, {DH_FIELD_LAUNDRY_TIMESTAMP: end}
        )
