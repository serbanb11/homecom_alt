"""Tests for the Bacon (Matter/MQTT device-shadow) helpers."""

import asyncio
import base64
import json
import logging
import threading
from datetime import UTC, datetime
from typing import Any, Self
from unittest.mock import AsyncMock

import pytest

from homecom_alt import bacon
from homecom_alt.bacon import (
    BaconMqttClient,
    HomeComBaconAp,
    HomeComBaconDevice,
    HomeComBaconDh,
    HomeComBaconRac,
    async_classify_bacon_device,
    async_get_bacon_devices,
    async_get_rac_history,
    classify_bacon_device,
    decode_jwt_exp,
    decode_jwt_sub,
    generate_client_id,
    parse_topic,
)
from homecom_alt.const import BACON_AP_TYPE, BACON_DH_TYPE, BACON_RAC_TYPE
from homecom_alt.exceptions import (
    ApiError,
    AuthFailedError,
    MqttNotAuthorizedError,
)
from homecom_alt.model import BHCDeviceBacon, BHCDeviceBaconRac


def _make_jwt(payload: dict) -> str:
    """Build an unsigned JWT string with the given payload."""

    def b64(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{b64({'alg': 'RS256'})}.{b64(payload)}.signature"


def test_decode_jwt_sub_ok() -> None:
    """The sub claim is returned."""
    token = _make_jwt({"sub": "f8569fbf-1234", "aud": ["bacon"]})
    assert decode_jwt_sub(token) == "f8569fbf-1234"


def test_decode_jwt_sub_invalid() -> None:
    """Malformed tokens yield None instead of raising."""
    assert decode_jwt_sub("not-a-jwt") is None
    assert decode_jwt_sub("") is None


def test_decode_jwt_exp_ok() -> None:
    """The exp claim is returned as an aware UTC datetime."""
    token = _make_jwt({"sub": "f8569fbf-1234", "exp": 1893456000})
    assert decode_jwt_exp(token) == datetime(2030, 1, 1, tzinfo=UTC)


def test_decode_jwt_exp_missing_or_invalid() -> None:
    """A missing, non-numeric or unparsable exp yields None instead of raising."""
    assert decode_jwt_exp(_make_jwt({"sub": "abc"})) is None
    assert decode_jwt_exp(_make_jwt({"exp": "soon"})) is None
    assert decode_jwt_exp("not-a-jwt") is None


def test_generate_client_id_is_64_hex() -> None:
    """The broker only accepts 64-char hex client ids."""
    cid = generate_client_id()
    assert len(cid) == 64
    int(cid, 16)  # raises if not hex
    assert cid != generate_client_id()


class _FakeResponse:
    def __init__(self, status: int, data: Any) -> None:
        self.status = status
        self._data = data

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    async def json(self, content_type: str | None = "application/json") -> Any:
        if isinstance(self._data, Exception):
            raise self._data
        return self._data


class _FakeSession:
    def __init__(self, response: _FakeResponse) -> None:
        self._response = response
        self.last_headers: dict | None = None

    def get(self, url: str, headers: dict | None = None) -> _FakeResponse:
        self.last_headers = headers
        return self._response

    def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.last_url = url
        self.last_headers = kwargs.get("headers")
        self.last_json = kwargs.get("json")
        return self._response


@pytest.mark.asyncio
async def test_async_get_bacon_devices_maps_serials() -> None:
    """Serials are mapped to the standard device dict shape."""
    session = _FakeSession(_FakeResponse(200, ["86DM-580-1", "86DM-580-2"]))
    devices = await async_get_bacon_devices(session, "token")
    assert devices == [
        {"deviceId": "86DM-580-1", "deviceType": "bacon_rac"},
        {"deviceId": "86DM-580-2", "deviceType": "bacon_rac"},
    ]
    assert session.last_headers["Authorization"] == "Bearer token"


@pytest.mark.asyncio
async def test_async_get_bacon_devices_unauthorized() -> None:
    """A 401 raises AuthFailedError."""
    session = _FakeSession(_FakeResponse(401, None))
    with pytest.raises(AuthFailedError):
        await async_get_bacon_devices(session, "token")


# ---------------------------------------------------------------------------
# async_get_rac_history (history service, GraphQL)
# ---------------------------------------------------------------------------

_EMON = {
    "timestamp": 1763251200,
    "totalElectricalEnergyConsumptionHeat": 12.5,
    "totalElectricalEnergyConsumptionCool": 71.4,
    "totalElectricalEnergyConsumptionDry": 0.3,
    "totalElectricalEnergyConsumptionFan": 0.1,
    "totalThermalEnergyOutputHeat": 40.2,
    "totalThermalEnergyOutputCool": 387.4,
}


def _extended(timestamp: int, power: float) -> dict:
    return {"timestamp": timestamp, "currentRealTimePower": power, "outdoorTemp": 6.5}


@pytest.mark.asyncio
async def test_rac_history_returns_totals_and_newest_extended_row() -> None:
    """The newest extended row wins whatever order the service lists them in."""
    payload = {
        "data": {
            "emon": {"items": [_EMON]},
            "extended": {
                "items": [
                    _extended(1763290000, 420.0),
                    _extended(1763291800, 515.0),
                    _extended(1763288200, 380.0),
                ]
            },
        }
    }
    session = _FakeSession(_FakeResponse(200, payload))

    history = await async_get_rac_history(session, "tok", "86DM-1", now=1763292000)

    assert history == {"emon": _EMON, "extended": _extended(1763291800, 515.0)}
    assert session.last_url == "https://history.euc1.bacon.bosch-tt-cw.com/graphql"
    assert session.last_headers["Authorization"] == "Bearer tok"
    variables = session.last_json["variables"]
    assert variables["serialNumbers"] == ["86DM-1"]
    assert variables["serialNumber"] == "86DM-1"
    assert variables["now"] == 1763292000
    assert variables["since"] == 1763292000 - 2 * 60 * 60


@pytest.mark.asyncio
async def test_rac_history_region() -> None:
    """The region picks the host, as for the broker and the claiming service."""
    session = _FakeSession(_FakeResponse(200, {"data": {}}))
    await async_get_rac_history(session, "tok", "86DM-1", "use1", now=0)
    assert session.last_url == "https://history.use1.bacon.bosch-tt-cw.com/graphql"


@pytest.mark.asyncio
async def test_rac_history_serial_not_readable() -> None:
    """A serial the account may not read is no data, not an error."""
    payload = {
        "data": {"emon": None, "extended": None},
        "errors": [
            {
                "path": ["emon"],
                "errorType": "PermissionError",
                "message": "User does not have permission to access serial number x",
            }
        ],
    }
    session = _FakeSession(_FakeResponse(200, payload))
    history = await async_get_rac_history(session, "tok", "x", now=0)
    assert history == {"emon": None, "extended": None}


@pytest.mark.asyncio
async def test_rac_history_never_logs_the_serial(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The service's error messages name the serial; logs and errors must not."""
    message = "User does not have permission to access serial number 86DM123456789"
    error = {"path": ["emon"], "errorType": "PermissionError", "message": message}
    caplog.set_level(logging.DEBUG, logger="homecom_alt")

    partial = {"data": {"emon": None, "extended": None}, "errors": [error]}
    await async_get_rac_history(
        _FakeSession(_FakeResponse(200, partial)), "tok", "86DM123456789", now=0
    )
    assert "PermissionError" in caplog.text
    assert "86DM123456789" not in caplog.text

    rejected = {"data": None, "errors": [error]}
    with pytest.raises(ApiError) as exc_info:
        await async_get_rac_history(
            _FakeSession(_FakeResponse(200, rejected)), "tok", "86DM123456789", now=0
        )
    assert "PermissionError" in str(exc_info.value)
    assert "86DM123456789" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_rac_history_no_recent_extended_row() -> None:
    """Totals still come back when the unit published nothing lately."""
    payload = {"data": {"emon": {"items": [_EMON]}, "extended": {"items": []}}}
    session = _FakeSession(_FakeResponse(200, payload))
    history = await async_get_rac_history(session, "tok", "x", now=0)
    assert history == {"emon": _EMON, "extended": None}


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 500])
async def test_rac_history_http_error_is_never_an_auth_failure(status: int) -> None:
    """Even a 401 is an ApiError: this call must never start a reauth."""
    session = _FakeSession(_FakeResponse(status, None))
    with pytest.raises(ApiError) as err:
        await async_get_rac_history(session, "tok", "x", now=0)
    assert not isinstance(err.value, AuthFailedError)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"data": None, "errors": [{"message": "Validation error"}]},
        ["not", "an", "object"],
        ValueError("not json"),
    ],
)
async def test_rac_history_unusable_answer(payload: Any) -> None:
    """A rejected query or a body that is not GraphQL JSON is an ApiError."""
    session = _FakeSession(_FakeResponse(200, payload))
    with pytest.raises(ApiError):
        await async_get_rac_history(session, "tok", "x", now=0)


# ---------------------------------------------------------------------------
# BaconMqttClient.async_connect
# ---------------------------------------------------------------------------


class _FakeReasonCode:
    """Stand-in for paho's ReasonCode: a numeric value with a printable name."""

    def __init__(self, value: int, name: str) -> None:
        self.value = value
        self.name = name

    def __str__(self) -> str:
        return self.name


class _FakeMqttClient:
    """Minimal paho client double that replays a scripted CONNACK."""

    reason_code: Any = _FakeReasonCode(0, "Success")
    last: Any = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.init_args = args
        self.init_kwargs = kwargs
        self.on_connect: Any = None
        self.on_message: Any = None
        self.on_disconnect: Any = None
        self.credentials: tuple | None = None
        self.headers: dict | None = None
        self.subscriptions: list[str] = []
        self.published: list[tuple[str, Any]] = []
        self.loop_stopped = False
        _FakeMqttClient.last = self

    def ws_set_options(
        self, path: str | None = None, headers: dict | None = None
    ) -> None:
        self.ws_path = path
        self.headers = headers

    def username_pw_set(self, username: str, password: str | None = None) -> None:
        self.credentials = (username, password)

    def tls_set_context(self, context: Any) -> None:
        self.ssl_context = context

    def connect(self, host: str, port: int, keepalive: int = 60) -> None:
        self.target = (host, port, keepalive)

    def loop_start(self) -> None:
        """Deliver the scripted CONNACK the way paho's network thread would."""
        self.on_connect(self, None, {}, type(self).reason_code, None)

    def loop_stop(self) -> None:
        self.loop_stopped = True

    def disconnect(self) -> None:
        self.disconnected = True

    def subscribe(self, topic: str) -> None:
        self.subscriptions.append(topic)

    def publish(self, topic: str, payload: Any = None) -> None:
        self.published.append((topic, payload))


def _install_fake_mqtt(
    monkeypatch: pytest.MonkeyPatch, reason_code: Any
) -> type[_FakeMqttClient]:
    """Patch paho's Client with the double, answering with ``reason_code``."""
    monkeypatch.setattr(_FakeMqttClient, "reason_code", reason_code)
    monkeypatch.setattr(bacon.mqtt, "Client", _FakeMqttClient)
    return _FakeMqttClient


@pytest.mark.asyncio
async def test_async_connect_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """A successful CONNACK subscribes the user namespace and records the token."""
    fake = _install_fake_mqtt(monkeypatch, _FakeReasonCode(0, "Success"))
    token = _make_jwt({"sub": "sub-1", "exp": 1893456000})
    client = BaconMqttClient("a" * 64)

    await client.async_connect(token, "sub-1")

    assert client.is_connected is True
    assert fake.last.subscriptions == ["users/sub-1/#"]
    assert fake.last.credentials == ("sub-1", token)
    assert client.token_expires_at == datetime(2030, 1, 1, tzinfo=UTC)


@pytest.mark.asyncio
async def test_async_connect_disables_paho_auto_reconnect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Paho must never re-dial itself: it would replay a refused access token."""
    fake = _install_fake_mqtt(monkeypatch, _FakeReasonCode(0, "Success"))
    client = BaconMqttClient("a" * 64)

    await client.async_connect(_make_jwt({"sub": "sub-1"}), "sub-1")

    assert fake.last.init_kwargs["reconnect_on_failure"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason_code",
    [
        _FakeReasonCode(135, "Not authorized"),
        _FakeReasonCode(134, "Bad user name or password"),
        _FakeReasonCode(135, "ReasonCode 135"),
    ],
    ids=["not-authorized", "bad-credentials", "numeric-only"],
)
async def test_async_connect_credential_refusal_is_transport_error(
    monkeypatch: pytest.MonkeyPatch, reason_code: Any
) -> None:
    """A refused password is a transport failure, never an AuthFailedError.

    The MQTT password is the access token, so this means "reconnect with a fresh
    token", not "the OAuth refresh token is dead" — mapping it onto
    AuthFailedError is what used to trigger a spurious reauth. It must also be
    raised as soon as the CONNACK lands instead of after the 15 s timeout.
    """
    _install_fake_mqtt(monkeypatch, reason_code)
    client = BaconMqttClient("a" * 64)

    with pytest.raises(MqttNotAuthorizedError) as excinfo:
        async with asyncio.timeout(5):
            await client.async_connect(_make_jwt({"sub": "sub-1"}), "sub-1")

    assert not isinstance(excinfo.value, AuthFailedError)
    assert client.is_connected is False


@pytest.mark.asyncio
async def test_async_connect_other_refusal_is_plain_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refusals unrelated to credentials stay generic ApiErrors."""
    _install_fake_mqtt(monkeypatch, _FakeReasonCode(151, "Quota exceeded"))
    client = BaconMqttClient("a" * 64)

    with pytest.raises(ApiError) as excinfo:
        async with asyncio.timeout(5):
            await client.async_connect(_make_jwt({"sub": "sub-1"}), "sub-1")

    assert not isinstance(excinfo.value, MqttNotAuthorizedError)


def test_token_expires_at_without_session() -> None:
    """No connect attempt yet → no known expiry."""
    assert BaconMqttClient("a" * 64).token_expires_at is None


# ---------------------------------------------------------------------------
# parse_topic
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("topic", "expected"),
    [
        (
            "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
            ("86DM-1", "shadows", "state/get/accepted"),
        ),
        (
            "users/sub-1/devices/86DM-1/topics/sensor",
            ("86DM-1", "topics", "sensor"),
        ),
        (
            "users/sub-1/devices/86DM-1/commands/export",
            ("86DM-1", "commands", "export"),
        ),
        # Account-level: no devices/ segment, so no serial.
        ("users/sub-1/commands/export", (None, "commands", "export")),
    ],
)
def test_parse_topic_forms(topic: str, expected: tuple) -> None:
    """Both the device and the account topic shapes are split correctly."""
    assert tuple(parse_topic(topic)) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "topic", ["", "users", "users/sub-1", "nope/sub-1/devices/x/y"]
)
def test_parse_topic_rejects_foreign_topics(topic: str) -> None:
    """Anything that is not a bacon topic is rejected rather than raising."""
    assert parse_topic(topic) is None


# ---------------------------------------------------------------------------
# topics/* capture — the channel that carries roomTemperature
# ---------------------------------------------------------------------------


class _FakeMessage:
    """Stand-in for paho's MQTTMessage."""

    def __init__(self, topic: str, payload: Any) -> None:
        self.topic = topic
        self.payload = (
            payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        )


async def _connected_client(monkeypatch: pytest.MonkeyPatch) -> BaconMqttClient:
    """Return a client with a live fake session, ready to receive messages."""
    _install_fake_mqtt(monkeypatch, _FakeReasonCode(0, "Success"))
    client = BaconMqttClient("a" * 64)
    await client.async_connect(_make_jwt({"sub": "sub-1"}), "sub-1")
    return client


def _deliver(client: BaconMqttClient, topic: str, payload: Any) -> None:
    """Feed a message in the way paho's network thread would."""
    client._on_message(None, None, _FakeMessage(topic, payload))


@pytest.mark.asyncio
async def test_sensor_topic_is_captured_not_discarded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RoomTemperature arrives on topics/sensor and must survive the demux.

    This is the whole point of the change: the payload was previously dropped
    because it is not a shadow reply, which is why current_temperature was
    unobtainable.
    """
    client = await _connected_client(monkeypatch)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/sensor",
        {"deviceType": "rac", "items": [{"timestamp": 1, "roomTemperature": 24.5}]},
    )

    assert client.get_sensor("86DM-1") == {"timestamp": 1, "roomTemperature": 24.5}


@pytest.mark.asyncio
async def test_sensor_returns_latest_item(monkeypatch: pytest.MonkeyPatch) -> None:
    """The newest item of the batch wins."""
    client = await _connected_client(monkeypatch)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/sensor",
        {"items": [{"roomTemperature": 20.0}, {"roomTemperature": 22.5}]},
    )

    assert client.get_sensor("86DM-1") == {"roomTemperature": 22.5}


@pytest.mark.asyncio
async def test_meta_and_info_topics_are_captured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Meta and info are cached alongside sensor."""
    client = await _connected_client(monkeypatch)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/meta",
        {"operationMode": {"enum": ["cool", "heat"], "ro": False}},
    )
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/info",
        {"online": True, "firmwareVersion": "1.2.3"},
    )

    assert client.get_metadata("86DM-1") == {
        "operationMode": {"enum": ["cool", "heat"], "ro": False}
    }
    assert client.get_info("86DM-1") == {"online": True, "firmwareVersion": "1.2.3"}


@pytest.mark.asyncio
async def test_accessors_are_none_before_any_publish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """topics/* cannot be polled, so nothing is known until the device pushes."""
    client = await _connected_client(monkeypatch)

    assert client.get_sensor("86DM-1") is None
    assert client.get_metadata("86DM-1") is None
    assert client.get_info("86DM-1") is None


@pytest.mark.asyncio
async def test_malformed_sensor_payloads_do_not_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Absent/odd shapes yield None rather than an exception."""
    client = await _connected_client(monkeypatch)
    topic = "users/sub-1/devices/86DM-1/topics/sensor"

    for payload in ({"items": []}, {"items": "nope"}, {"no_items": 1}, [1, 2]):
        _deliver(client, topic, payload)
        assert client.get_sensor("86DM-1") is None


@pytest.mark.asyncio
async def test_raw_snapshot_records_topic_and_arrival_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every channel lands in the snapshot with an ISO timestamp."""
    client = await _connected_client(monkeypatch)

    _deliver(client, "users/sub-1/devices/86DM-1/topics/sensor", {"items": []})
    _deliver(client, "users/sub-1/commands/export", {"ok": True})

    snapshot = client.raw_snapshot()
    assert "86DM-1/topics/sensor" in snapshot
    # Account-level topics have no serial.
    assert "-/commands/export" in snapshot
    datetime.fromisoformat(snapshot["86DM-1/topics/sensor"]["received_at"])


@pytest.mark.asyncio
async def test_raw_snapshot_caps_oversized_payloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A gzip+base64 blob is replaced by its size, not stored whole."""
    client = await _connected_client(monkeypatch)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/update/documents",
        {"schedules": "x" * 50_000},
    )

    stored = client.raw_snapshot()["86DM-1/shadows/state/update/documents"]["payload"]
    assert stored["schedules"] == {"__truncated__": 50_000}


def test_raw_snapshot_thread_safe_during_concurrent_caching() -> None:
    """raw_snapshot() must not raise while messages land on the paho thread.

    ``_cache_raw`` runs on paho's network thread and ``raw_snapshot`` on the
    event loop. Each delivered message here uses a fresh serial, so the cache
    keeps growing; without a lock the snapshot's ``sorted(self._raw.items())``
    would hit "dictionary changed size during iteration".
    """
    client = BaconMqttClient("a" * 64)
    inserts = 3000
    errors: list[BaseException] = []

    def writer() -> None:
        for i in range(inserts):
            try:
                _deliver(
                    client,
                    f"users/sub-1/devices/dev-{i}/topics/sensor",
                    {"items": [{"i": i}]},
                )
            except BaseException as err:  # noqa: BLE001 - surfaced to the test
                errors.append(err)
                return

    thread = threading.Thread(target=writer)
    thread.start()
    # Snapshot continuously while the cache keeps gaining new keys, so the
    # snapshot's iteration overlaps a mutation on the writer thread.
    while thread.is_alive():
        assert isinstance(client.raw_snapshot(), dict)
    thread.join()

    assert not errors
    assert len(client.raw_snapshot()) == inserts


@pytest.mark.asyncio
async def test_undecodable_payload_is_kept_as_raw(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-JSON body is still recorded so the topic is not silently lost."""
    client = await _connected_client(monkeypatch)

    _deliver(client, "users/sub-1/devices/86DM-1/topics/sensor", b"\xff not json")

    payload = client.raw_snapshot()["86DM-1/topics/sensor"]["payload"]
    assert "__raw__" in payload


@pytest.mark.asyncio
async def test_raw_listener_sees_every_channel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """register_raw_listener fires for shadow and topics alike."""
    client = await _connected_client(monkeypatch)
    seen: list[tuple] = []
    client.register_raw_listener(lambda s, p, _payload: seen.append((s, p)))

    _deliver(client, "users/sub-1/devices/86DM-1/topics/sensor", {"items": []})
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": {}, "desired": {}}},
    )
    await asyncio.sleep(0)  # let call_soon_threadsafe callbacks run

    assert ("86DM-1", "topics/sensor") in seen
    assert ("86DM-1", "shadows/state/get/accepted") in seen


# ---------------------------------------------------------------------------
# regression guards for the shadow behaviour the demux must not disturb
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_only_get_accepted_resolves_a_pending_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """update/accepted may be a partial delta and must not answer a get."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    await asyncio.sleep(0)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/update/accepted",
        {"state": {"reported": {"powerEnabled": True}}},
    )
    await asyncio.sleep(0)
    assert not task.done()

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": {"tempSetpoint": 21}, "desired": {}}},
    )
    assert await task == {"reported": {"tempSetpoint": 21}, "desired": {}}


@pytest.mark.asyncio
async def test_get_rejected_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """A rejected shadow get keeps failing the pending read."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    await asyncio.sleep(0)

    _deliver(client, "users/sub-1/devices/86DM-1/shadows/state/get/rejected", {})

    with pytest.raises(ApiError, match=r"state shadow get rejected for 86DM\*\*\*$"):
        await task


@pytest.mark.parametrize(
    ("serial", "masked"),
    [("86DM123456789", "86DM***"), ("86DM", "***"), ("", "***")],
)
def test_mask_serial(serial: str, masked: str) -> None:
    """Enough of a serial to tell devices apart, not enough to identify one."""
    assert bacon.mask_serial(serial) == masked


@pytest.mark.asyncio
async def test_topics_message_does_not_resolve_a_shadow_get(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Capturing topics/* must not leak into the shadow request/response path."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    await asyncio.sleep(0)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/sensor",
        {"items": [{"roomTemperature": 24.5}]},
    )
    await asyncio.sleep(0)

    assert not task.done()
    task.cancel()


@pytest.mark.asyncio
async def test_other_shadows_do_not_resolve_a_state_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A schedule or $package get/accepted must not answer a state get (hass#203).

    The device has three shadows and the wildcard subscription delivers all of
    them; the first get/accepted for the serial used to win the race.
    """
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    await asyncio.sleep(0)

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/schedule/get/accepted",
        {"state": {"reported": {"schedules": "H4sI...", "tz": "CET", "idx": 1}}},
    )
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/$package/get/accepted",
        {"state": {"reported": {"ap_blwp_v1": {"version": "1.0"}}}},
    )
    await asyncio.sleep(0)
    assert not task.done()

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": {"powerEnabled": True}, "desired": {}}},
    )
    assert await task == {"reported": {"powerEnabled": True}, "desired": {}}


@pytest.mark.asyncio
async def test_other_shadows_do_not_reach_state_listeners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A schedule update is not a state change; raw listeners still see it."""
    client = await _connected_client(monkeypatch)
    states: list[dict] = []
    raw: list[str] = []
    client.register_listener("86DM-1", states.append)
    client.register_raw_listener(lambda _s, path, _payload: raw.append(path))

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/schedule/update/accepted",
        {"state": {"reported": {"idx": 2}}},
    )
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/update/accepted",
        {"state": {"reported": {"powerEnabled": False}}},
    )
    await asyncio.sleep(0)

    assert states == [{"reported": {"powerEnabled": False}, "desired": {}}]
    assert "shadows/schedule/update/accepted" in raw


@pytest.mark.asyncio
async def test_other_shadow_get_rejected_does_not_fail_a_state_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected schedule get leaves the pending state read untouched."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    await asyncio.sleep(0)

    _deliver(client, "users/sub-1/devices/86DM-1/shadows/schedule/get/rejected", {})
    await asyncio.sleep(0)
    assert not task.done()

    _deliver(client, "users/sub-1/devices/86DM-1/shadows/state/get/rejected", {})
    with pytest.raises(ApiError):
        await task


@pytest.mark.asyncio
async def test_async_set_feature_publishes_desired() -> None:
    """async_set_feature publishes the boolean field to the shadow's desired."""
    client = AsyncMock()
    rac = HomeComBaconRac(client, "86DM-1")

    await rac.async_set_feature("ionizerEnabled", enabled=True)
    client.async_set_desired.assert_awaited_once_with(
        "86DM-1", {"ionizerEnabled": True}
    )

    client.async_set_desired.reset_mock()
    await rac.async_set_feature("fullPowerEnabled", 0)
    client.async_set_desired.assert_awaited_once_with(
        "86DM-1", {"fullPowerEnabled": False}
    )


# ---------------------------------------------------------------------------
# Air purifiers (bacon_ap): classification, per-shadow reads, controls
# ---------------------------------------------------------------------------

_AP_INFO = {"online": True, "appliance": {"type": "air_4000i"}}
_AP_STATE = {
    "powerEnabled": True,
    "opMode": "auto",
    "fanSpeed": 1,
    "childLockEnabled": False,
    "lightEnabled": False,
    "displayEnabled": False,
    "onTimer": 0,
    "offTimer": 0,
    "filterReset": False,
}

# A Dry 6000i state shadow, with the field names of HomeCom Easy 6.0.0.
_DH_STATE = {
    "powerEnabled": True,
    "opMode": "auto",
    "humiditySetpoint": 50,
    "childLockEnabled": False,
    "displayEnabled": True,
    "laundryModeTimestamp": 0,
    "onTimestamp": 0,
    "offTimestamp": 0,
}


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"info": _AP_INFO}, BACON_AP_TYPE),
        ({"info": {"appliance": {"type": "Air 4001i"}}}, BACON_AP_TYPE),
        ({"info": {"appliance": {"type": "air_4000i_v2"}}}, BACON_AP_TYPE),
        ({"info": {"appliance": {"type": "rac_midea"}}}, BACON_RAC_TYPE),
        # HomeCom Easy 6.0.0 dehumidifiers (bosch-homecom-hass#248).
        ({"info": {"appliance": {"type": "dry_4000i_v2"}}}, BACON_DH_TYPE),
        ({"info": {"appliance": {"type": "dry_6000i_v2"}}}, BACON_DH_TYPE),
        ({"info": {"appliance": {"type": "dry_8000i_v2"}}}, BACON_DH_TYPE),
        ({"info": {"appliance": {"type": "Dry 6000i"}}}, BACON_DH_TYPE),
        # Every AC name in the app's BaconDeviceModel lists.
        ({"info": {"appliance": {"type": "ac_186i3"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "ae_700"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "cl_7000i"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "ui_midea_unknown"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "rac_midea_v2"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "climate_series"}}}, BACON_RAC_TYPE),
        ({"info": {"appliance": {"type": "Climate Series"}}}, BACON_RAC_TYPE),
        # Families the library does not support are left to the fallbacks.
        ({"info": {"appliance": {"type": "dhw_heatpump"}}}, None),
        ({"info": {"appliance": {"type": "aq_4000i_v2"}}}, None),
        ({"info": {"appliance": {"type": ""}}}, None),
        ({"info": {"appliance": "junk"}}, None),
        ({"package": {"ap_blwp_v1": {"version": "1.0.1"}}}, BACON_AP_TYPE),
        ({"package": {"rac_midea_v1": {"version": "2.4.2"}}}, BACON_RAC_TYPE),
        ({"package": {"something_else": {}}}, None),
        ({"reported": _AP_STATE}, BACON_AP_TYPE),
        ({"reported": {"powerEnabled": True, "tempSetpoint": 23}}, BACON_RAC_TYPE),
        ({"reported": {"powerEnabled": True, "opMode": "cool"}}, None),
        ({"reported": _DH_STATE}, BACON_DH_TYPE),
        # A dehumidifier also reports the purifier's displayEnabled.
        ({"reported": {"humiditySetpoint": 50, "displayEnabled": True}}, BACON_DH_TYPE),
        ({"reported": {"laundryModeTimestamp": 0}}, BACON_DH_TYPE),
        ({}, None),
    ],
)
def test_classify_bacon_device(kwargs: dict, expected: str | None) -> None:
    """Appliance type wins, then the firmware package, then family-only fields."""
    assert classify_bacon_device(**kwargs) == expected


def test_classify_bacon_device_prefers_appliance_type() -> None:
    """A conclusive topics/info is not second-guessed by the other sources."""
    assert (
        classify_bacon_device(
            info=_AP_INFO,
            package={"rac_midea_v1": {}},
            reported={"tempSetpoint": 23},
        )
        == BACON_AP_TYPE
    )


@pytest.mark.asyncio
async def test_async_classify_waits_for_retained_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fresh connect classifies from topics/info arriving a moment later."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(
        async_classify_bacon_device(client, "86DM-1", info_timeout=2)
    )
    await asyncio.sleep(0)
    assert not task.done()

    _deliver(client, "users/sub-1/devices/86DM-1/topics/info", _AP_INFO)
    assert await task == BACON_AP_TYPE
    # The wait registered a one-off raw listener and removed it again.
    assert client._raw_listeners == []
    # No shadow read was needed.
    assert _FakeMqttClient.last.published == []


@pytest.mark.asyncio
async def test_async_classify_falls_back_to_package_shadow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without info the $package shadow is read, and only that shadow answers."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(
        async_classify_bacon_device(client, "86DM-1", info_timeout=0.01)
    )
    await asyncio.sleep(0.05)
    assert _FakeMqttClient.last.published == [
        ("users/sub-1/devices/86DM-1/shadows/$package/get", "")
    ]

    # A state get/accepted for the same serial must not answer the package read.
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": {"tempSetpoint": 23}}},
    )
    await asyncio.sleep(0)
    assert not task.done()

    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/$package/get/accepted",
        {"state": {"reported": {"ap_blwp_v1": {"version": "1.0.1"}}}},
    )
    assert await task == BACON_AP_TYPE
    assert client.get_package("86DM-1") == {"ap_blwp_v1": {"version": "1.0.1"}}


@pytest.mark.asyncio
async def test_async_classify_falls_back_to_state_then_rac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With neither info nor package the state shadow decides; else bacon_rac."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(
        async_classify_bacon_device(
            client, "86DM-1", info_timeout=0.01, shadow_timeout=0.05
        )
    )
    await asyncio.sleep(0.1)  # $package read times out
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": _AP_STATE}},
    )
    assert await task == BACON_AP_TYPE

    # Nothing answers at all: the pre-purifier default.
    assert (
        await async_classify_bacon_device(
            client, "86DM-2", info_timeout=0.01, shadow_timeout=0.02
        )
        == BACON_RAC_TYPE
    )


@pytest.mark.asyncio
async def test_async_classify_unknown_appliance_reads_the_shadows(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An appliance type outside the known families no longer means an AC.

    It falls through to the $package and state shadows, and a device none of
    them identifies still gets the bacon_rac default.
    """
    caplog.set_level(logging.DEBUG, logger="homecom_alt.bacon")
    client = await _connected_client(monkeypatch)
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/topics/info",
        {"appliance": {"type": "dhw_heatpump"}},
    )
    task = asyncio.ensure_future(
        async_classify_bacon_device(
            client, "86DM-1", info_timeout=0.01, shadow_timeout=0.05
        )
    )
    await asyncio.sleep(0)
    assert ("users/sub-1/devices/86DM-1/shadows/$package/get", "") in (
        _FakeMqttClient.last.published
    )
    assert await task == BACON_RAC_TYPE
    assert "'dhw_heatpump'" in caplog.text
    assert "86DM-1" not in caplog.text


@pytest.mark.asyncio
async def test_async_classify_dehumidifier_from_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without info or package, a dehumidifier's state shadow identifies it."""
    client = await _connected_client(monkeypatch)
    task = asyncio.ensure_future(
        async_classify_bacon_device(
            client, "86DM-1", info_timeout=0.01, shadow_timeout=0.05
        )
    )
    await asyncio.sleep(0.1)  # $package read times out
    _deliver(
        client,
        "users/sub-1/devices/86DM-1/shadows/state/get/accepted",
        {"state": {"reported": _DH_STATE}},
    )
    assert await task == BACON_DH_TYPE


@pytest.mark.asyncio
async def test_async_wait_for_topic_returns_cached_immediately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A topic already seen is returned without waiting."""
    client = await _connected_client(monkeypatch)
    _deliver(client, "users/sub-1/devices/86DM-1/topics/info", _AP_INFO)
    assert await client.async_wait_for_topic("86DM-1", "info", timeout=0) == _AP_INFO
    assert await client.async_wait_for_topic("86DM-1", "meta", timeout=0.01) is None


@pytest.mark.asyncio
async def test_get_package_none_until_seen(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_package is a cache read: None before the shadow has been fetched."""
    client = await _connected_client(monkeypatch)
    assert client.get_package("86DM-1") is None
    _deliver(client, "users/sub-1/devices/86DM-1/shadows/$package/get/accepted", {})
    assert client.get_package("86DM-1") is None


@pytest.mark.asyncio
async def test_package_get_rejected_fails_only_the_package_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each shadow's get/rejected fails its own pending read, not another's."""
    client = await _connected_client(monkeypatch)
    state_task = asyncio.ensure_future(client.async_get_state("86DM-1", timeout=5))
    package_task = asyncio.ensure_future(
        client.async_get_shadow("86DM-1", "$package", timeout=5)
    )
    await asyncio.sleep(0)

    _deliver(client, "users/sub-1/devices/86DM-1/shadows/$package/get/rejected", {})
    with pytest.raises(ApiError, match=r"\$package shadow get rejected"):
        await package_task
    assert not state_task.done()
    state_task.cancel()


@pytest.mark.asyncio
async def test_ap_set_fan_speed_writes_manual_mode() -> None:
    """A speed write always carries opMode=manual, plus power when asked."""
    client = AsyncMock()
    ap = HomeComBaconAp(client, "86DM-1")
    assert ap.device_type == BACON_AP_TYPE

    await ap.async_set_fan_speed(2)
    client.async_set_desired.assert_awaited_once_with(
        "86DM-1", {"opMode": "manual", "fanSpeed": 2}
    )

    client.async_set_desired.reset_mock()
    await ap.async_set_fan_speed(3, power_on=True)
    client.async_set_desired.assert_awaited_once_with(
        "86DM-1", {"opMode": "manual", "fanSpeed": 3, "powerEnabled": True}
    )


@pytest.mark.asyncio
async def test_ap_timer_reset_and_mode_writes() -> None:
    """Timer, filter-reset and mode/power writes publish the expected fields."""
    client = AsyncMock()
    ap = HomeComBaconAp(client, "86DM-1")

    await ap.async_set_timer("offTimer", 120)
    client.async_set_desired.assert_awaited_with("86DM-1", {"offTimer": 120})
    with pytest.raises(ValueError, match="not a timer field"):
        await ap.async_set_timer("fanSpeed", 1)

    await ap.async_reset_filter()
    client.async_set_desired.assert_awaited_with("86DM-1", {"filterReset": True})

    await ap.async_set_mode("silent")
    client.async_set_desired.assert_awaited_with("86DM-1", {"opMode": "silent"})

    await ap.async_set_power(on=True, mode="auto")
    client.async_set_desired.assert_awaited_with(
        "86DM-1", {"powerEnabled": True, "opMode": "auto"}
    )

    await ap.async_set_feature("childLockEnabled", enabled=True)
    client.async_set_desired.assert_awaited_with("86DM-1", {"childLockEnabled": True})


def test_rac_facade_unchanged() -> None:
    """HomeComBaconRac keeps its type; the model alias still resolves."""
    rac = HomeComBaconRac(AsyncMock(), "86DM-1")
    assert rac.device_type == BACON_RAC_TYPE
    assert isinstance(rac, HomeComBaconDevice)
    assert BHCDeviceBaconRac is BHCDeviceBacon


@pytest.mark.asyncio
async def test_dh_writes_one_field_each() -> None:
    """Each dehumidifier control publishes the single field the app writes."""
    client = AsyncMock()
    dh = HomeComBaconDh(client, "86DM-1")
    assert dh.device_type == BACON_DH_TYPE

    await dh.async_set_humidity(55)
    client.async_set_desired.assert_awaited_with("86DM-1", {"humiditySetpoint": 55})

    await dh.async_set_mode("laundry")
    client.async_set_desired.assert_awaited_with("86DM-1", {"opMode": "laundry"})

    await dh.async_set_power(on=False)
    client.async_set_desired.assert_awaited_with("86DM-1", {"powerEnabled": False})

    await dh.async_set_feature("childLockEnabled", enabled=True)
    client.async_set_desired.assert_awaited_with("86DM-1", {"childLockEnabled": True})


@pytest.mark.asyncio
async def test_dh_laundry_timer() -> None:
    """The timer writes now + hours as an epoch end time; 0 means constant."""
    client = AsyncMock()
    dh = HomeComBaconDh(client, "86DM-1", now=lambda: 1_800_000_000.7)

    await dh.async_set_laundry_timer(3)
    client.async_set_desired.assert_awaited_with(
        "86DM-1", {"laundryModeTimestamp": 1_800_000_000 + 3 * 3600}
    )

    await dh.async_set_laundry_timer(0)
    client.async_set_desired.assert_awaited_with("86DM-1", {"laundryModeTimestamp": 0})

    client.async_set_desired.reset_mock()
    with pytest.raises(ValueError, match="negative"):
        await dh.async_set_laundry_timer(-1)
    client.async_set_desired.assert_not_awaited()
