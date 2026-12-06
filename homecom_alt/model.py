"""Type definitions for BHC."""

from dataclasses import dataclass

from .const import LOCAL_GATEWAY_HW_IDENT


@dataclass
class ConnectionOptions:
    """Options for BHC."""

    username: str | None = None
    token: str | None = None
    refresh_token: str | None = None
    code: str | None = None
    auth_provider: bool = False
    brand: str = "bosch"


@dataclass(frozen=True)
class BHCDeviceGeneric:
    """Data class for Generic device."""

    device: str | None
    firmware: list | None
    notifications: list | None


@dataclass(frozen=True)
class BHCDeviceRac:
    """Data class for BHC device."""

    device: str | None
    firmware: list | None
    notifications: list | None
    stardard_functions: list | None
    advanced_functions: list | None
    switch_programs: list | None


@dataclass(frozen=True)
class BHCDeviceK40:
    """Data class for K40 and K30 BHC device."""

    device: str | None
    firmware: list | None
    notifications: list | None
    # A /system/holidayModes bulk payload ({"values": [...], ...}) or None when
    # the bulk response missed the endpoint — never a list (issue hass#176).
    holiday_mode: dict | None
    away_mode: list | None
    power_limitation: list | None
    outdoor_temp: list | None
    heat_sources: dict | None
    dhw_circuits: list | None
    heating_circuits: list | None
    ventilation: list | None
    zones: list | None
    flame_indication: dict | None
    energy_history: list | None
    hourly_energy_history: list | None
    indoor_humidity: list | None
    devices: list | None
    energy_gas_unit: dict | None = None
    pool: dict | None = None
    solar_circuits: list | None = None
    # /heatSources/additionalHeater/operationMode and /system/silentMode/enabled
    # payloads, None when the appliance has no such resource.
    additional_heater: dict | None = None
    silent_mode: dict | None = None


@dataclass(frozen=True)
class BHCDeviceK40Local:
    """Data class for a K40 read over the K 40 RF Local API (LAN, read-only).

    ``resources`` maps a resource path to the gateway's payload, e.g.
    ``{"/dhwCircuits/dhw1/actualTemp": {"id": ..., "type": "floatValue",
    "writeable": 0, "value": 55.6, "unitOfMeasure": "C"}}``. Paths the appliance
    does not have are absent rather than present-and-``None``, so a caller can
    tell "not supported" from "supported but no value".

    ``unsupported`` lists the paths the gateway answered ``404``/``403`` for, so
    a consumer can see which families this particular system lacks without
    re-probing.

    The Local API is read-only and exposes no ``operationMode`` resource, so
    ``dhw_mode``/``hc_status`` are *derived* from ``overallStatus`` — see
    ``LOCAL_DHW_STATUS_TO_MODE``. ``dhw_mode`` is ``None`` when the status has no
    mapping (``away``, ``holiday``, ``extra``, ``td``, ``floor_drying``,
    ``dhw_disabled``), which a caller should treat as "cannot be represented as a
    mode" rather than as off.
    """

    device: str | None
    firmware: str | None
    resources: dict[str, dict]
    unsupported: tuple[str, ...] = ()
    dhw_mode: str | None = None
    hc_status: str | None = None


@dataclass(frozen=True)
class BHCLocalModule:
    """One module of the K 40 RF gateway's ``/system/basicInfo`` inventory.

    ``bus_id``/``token`` are the module's ``Id``/``Tok`` on the appliance bus
    and together identify it within one system. ``product_name`` is missing on
    some modules, the gateway itself among them. ``module_serial`` is ``None``
    when the gateway sent it as a JSON number: it then arrives in lossy
    scientific notation (``5.703731019068751e+21``) and must not be shown or
    used as an identity.
    """

    bus_id: str | None
    token: str | None
    version: str | None
    product_name: str | None
    hw_ident: str | None
    product_serial: str | None
    module_serial: str | None

    @property
    def is_gateway(self) -> bool:
        """Return whether this entry is the K 40 RF gateway itself."""
        return self.hw_ident == LOCAL_GATEWAY_HW_IDENT


@dataclass(frozen=True)
class BHCDeviceIcom:
    """Data class for icom heat-pump BHC device.

    Reflects the trimmed endpoint surface in homecom-api-endpoints.md:
    no away/power_limitation/outdoor_t1/zones/flame_indication/devices/recordings.
    """

    device: str | None
    firmware: list | None
    notifications: list | None
    holiday_mode: dict | None
    heat_sources: dict | None
    dhw_circuits: list | None
    heating_circuits: list | None
    solar_circuits: list | None
    ventilation: list | None
    system_info: dict | None
    system_bus: dict | None
    health_status: dict | None = None
    brand: dict | None = None
    # Same resources as on BHCDeviceK40; None when the heat pump lacks them.
    additional_heater: dict | None = None
    silent_mode: dict | None = None


@dataclass(frozen=True)
class BHCDeviceRrc2:
    """Data class for rrc2 (Remeha Remote Control) BHC device.

    Per issue #78 response dumps the gateway actually serves the K40-style
    /heatingCircuits, /dhwCircuits, /zones namespaces — only the field set
    is trimmed.
    """

    device: str | None
    firmware: list | None
    notifications: list | None
    zones: list | None
    heating_circuits: list | None
    dhw_circuits: list | None
    heat_sources: dict | None
    away_mode: dict | None
    outdoor_temp: dict | None
    indoor_humidity: dict | None
    devices: list | None
    gateway_info: dict | None
    system_location: dict | None
    # Daily and hourly energy history (the boiler's gas input in kWh). Not in
    # the app's rrc2 endpoint set, but CT200 gateways serve it
    # (bosch-homecom-hass#242). None or empty where the gateway does not.
    energy_history: list | None = None
    hourly_energy_history: list | None = None


@dataclass(frozen=True)
class BHCDeviceWddw2:
    """Data class for wddw2 BHC device."""

    device: str | None
    firmware: list | None
    notifications: list | None
    dhw_circuits: list | None
    heat_sources: dict | None = None
    water_total_consumption: dict | None = None
    holiday_mode: dict | None = None


@dataclass(frozen=True)
class BHCDeviceCommodule:
    """Data class for Commodule (wallbox/EV charger) device."""

    device: str | None
    firmware: list | None
    notifications: list | None
    charge_points: list | None
    eth0_state: dict | None
    wifi_state: dict | None


@dataclass(frozen=True)
class BHCDeviceBacon:
    """Data class for a Matter/Bacon device (AC, air purifier or dehumidifier).

    ``reported``/``desired`` are the raw shadow state maps
    (``powerEnabled``, ``opMode``, ``fanSpeed``, ``tempSetpoint`` …).

    ``sensor``/``metadata``/``info`` come from the push-only ``topics`` channel,
    not from the shadow, and are ``None`` until the device has published each one:

    * ``sensor`` — live readings, notably ``roomTemperature``, which the shadow
      does not carry at all.
    * ``metadata`` — typed capability metadata (allowed modes, setpoint bounds).
    * ``info`` — identity and health (``online``, firmware, signal strength).

    ``history`` comes from the history service, not MQTT (ACs only, see
    ``bacon.async_get_rac_history``): ``{"emon": …, "extended": …}``, or
    ``None`` until it has been read.
    """

    device: dict | None
    firmware: list | None
    reported: dict | None
    desired: dict | None
    sensor: dict | None = None
    metadata: dict | None = None
    info: dict | None = None
    history: dict | None = None


# The AC was the only bacon family before purifiers were supported.
BHCDeviceBaconRac = BHCDeviceBacon
