"""Constants for homecom_alt library."""

from typing import Final

from aiohttp.client import ClientTimeout

OAUTH_DOMAIN: Final[str] = "https://singlekey-id.com"
OAUTH_LOGIN: Final[str] = "/auth/connect/authorize"
OAUTH_LOGIN_PARAMS: Final[dict] = {
    "redirect_uri": "com.bosch.tt.dashtt.pointt://app/login",
    "client_id": "762162C0-FA2D-4540-AE66-6489F189FADC",
    "response_type": "code",
    "prompt": "login",
    "scope": (
        "openid email profile offline_access "
        "pointt.gateway.claiming pointt.gateway.removal "
        "pointt.gateway.list pointt.gateway.users "
        "pointt.gateway.resource.dashapp pointt.castt.flow.token-exchange "
        "bacon hcc.tariff.read"
    ),
    "code_challenge_method": "S256",
    "style_id": "tt_bsch",
}
OAUTH_ENDPOINT: Final[str] = "/auth/connect/token"
OAUTH_PARAMS: Final[dict] = {
    "grant_type": "authorization_code",
    "redirect_uri": "com.bosch.tt.dashtt.pointt://app/login",
    "client_id": "762162C0-FA2D-4540-AE66-6489F189FADC",
}

OAUTH_LOGIN_PARAMS_BUDERUS: Final[dict] = {
    "redirect_uri": "com.buderus.tt.dashtt://app/login",
    "client_id": "762162C0-FA2D-4540-AE66-6489F189FADC",
    "response_type": "code",
    "prompt": "login",
    "scope": (
        "openid email profile offline_access "
        "pointt.gateway.claiming pointt.gateway.removal "
        "pointt.gateway.list pointt.gateway.users "
        "pointt.gateway.resource.dashapp pointt.castt.flow.token-exchange "
        "bacon hcc.tariff.read"
    ),
    "code_challenge_method": "S256",
    "style_id": "tt_bud",
}
OAUTH_PARAMS_BUDERUS: Final[dict] = {
    "grant_type": "authorization_code",
    "redirect_uri": "com.buderus.tt.dashtt://app/login",
    "client_id": "762162C0-FA2D-4540-AE66-6489F189FADC",
}

OAUTH_REFRESH_PARAMS: Final[dict[str, str]] = {
    "grant_type": "refresh_token",
    "client_id": "762162C0-FA2D-4540-AE66-6489F189FADC",
}
OAUTH_BROWSER_VERIFIER: Final[str] = (
    "AZbpLzMvXigq_jz7_riwNDV8BQYT30prXGDyRHdQMo0GYre3si9YJfG4b1U-QWERtOiX_9mCJE2SAPvJMeM2yA"
)

BOSCHCOM_DOMAIN: Final[str] = "https://pointt-api.bosch-thermotechnology.com"
BOSCHCOM_ENDPOINT_GATEWAYS: Final[str] = "/pointt-api/api/v1/gateways/"
BOSCHCOM_ENDPOINT_FIRMWARE: Final[str] = "/resource/gateway/versionFirmware"
BOSCHCOM_ENDPOINT_BULK: Final[str] = "/pointt-api/api/v1/bulk"
BOSCHCOM_ENDPOINT_SYSTEM_INFO: Final[str] = "/resource/system/info"
BOSCHCOM_ENDPOINT_NOTIFICATIONS: Final[str] = "/resource/notifications"
BOSCHCOM_ENDPOINT_STANDARD: Final[str] = "/resource/airConditioning/standardFunctions"
BOSCHCOM_ENDPOINT_ADVANCED: Final[str] = "/resource/airConditioning/advancedFunctions"
BOSCHCOM_ENDPOINT_SWITCH: Final[str] = "/resource/airConditioning/switchPrograms/list"
BOSCHCOM_ENDPOINT_SWITCH_ENABLE: Final[str] = (
    "/resource/airConditioning/switchPrograms/enabled"
)
BOSCHCOM_ENDPOINT_SWITCH_PROGRAM: Final[str] = (
    "/resource/airConditioning/switchPrograms/activeProgram"
)
BOSCHCOM_ENDPOINT_TIME: Final[str] = "/resource/gateway/DateTime"
BOSCHCOM_ENDPOINT_TIME2: Final[str] = "/resource/gateway/dateTime"
BOSCHCOM_ENDPOINT_TIMER: Final[str] = "/resource/airConditioning/timers"
BOSCHCOM_ENDPOINT_PV_LIST: Final[str] = "/resource/pv/list"
BOSCHCOM_ENDPOINT_TEMP: Final[str] = "/resource/airConditioning/temperatureSetpoint"
BOSCHCOM_ENDPOINT_MODE: Final[str] = "/resource/airConditioning/operationMode"
BOSCHCOM_ENDPOINT_CONTROL: Final[str] = "/resource/airConditioning/acControl"
BOSCHCOM_ENDPOINT_FULL_POWER: Final[str] = "/resource/airConditioning/fullPowerMode"
BOSCHCOM_ENDPOINT_ECO: Final[str] = "/resource/airConditioning/ecoMode"
BOSCHCOM_ENDPOINT_FAN_SPEED: Final[str] = "/resource/airConditioning/fanSpeed"
BOSCHCOM_ENDPOINT_AIRFLOW_VERTICAL: Final[str] = (
    "/resource/airConditioning/airFlowVertical"
)
BOSCHCOM_ENDPOINT_AIRFLOW_HORIZONTAL: Final[str] = (
    "/resource/airConditioning/airFlowHorizontal"
)
BOSCHCOM_ENDPOINT_PLASMACLUSTER: Final[str] = (
    "/resource/airConditioning/airPurificationMode"
)
# 10 °C (Sharp-built) / 8 °C (Midea-built) frost-protection heating; the
# HomeCom app lists it with the other advanced functions.
BOSCHCOM_ENDPOINT_SETBACK_MODE: Final[str] = "/resource/airConditioning/setbackMode"
BOSCHCOM_ENDPOINT_AWAY_MODE: Final[str] = "/resource/system/awayMode/enabled"
BOSCHCOM_ENDPOINT_SILENT_MODE: Final[str] = "/resource/system/silentMode/enabled"
BOSCHCOM_ENDPOINT_POWER_LIMITATION: Final[str] = (
    "/resource/system/powerLimitation/active"
)
BOSCHCOM_ENDPOINT_OUTDOOR_TEMP: Final[str] = (
    "/resource/system/sensors/temperatures/outdoor_t1"
)
BOSCHCOM_ENDPOINT_HOLIDAY_MODE: Final[str] = "/resource/holidayMode/activeModes"
BOSCHCOM_ENDPOINT_HS_TOTAL_CONSUMPTION: Final[str] = (
    "/resource/heatSources/emon/totalConsumption"
)
BOSCHCOM_ENDPOINT_HS_TYPE: Final[str] = "/resource/heatSources/hs1/type"
BOSCHCOM_ENDPOINT_HS_PUMP_TYPE: Final[str] = "/resource/heatSources/hs1/heatPumpType"
BOSCHCOM_ENDPOINT_HS_STARTS: Final[str] = "/resource/heatSources/hs1/numberOfStarts"
BOSCHCOM_ENDPOINT_HS_INFLOW_TEMP: Final[str] = (
    "/resource/heatSources/hs1/brineCircuit/collectorInflowTemp"
)
BOSCHCOM_ENDPOINT_HS_OUTFLOW_TEMP: Final[str] = (
    "/resource/heatSources/hs1/brineCircuit/collectorOutflowTemp"
)
BOSCHCOM_ENDPOINT_HS_RETURN_TEMP: Final[str] = "/resource/heatSources/returnTemperature"
BOSCHCOM_ENDPOINT_HS_HEAT_DEMAND: Final[str] = "/resource/heatSources/actualHeatDemand"
BOSCHCOM_ENDPOINT_HS_WORKING_TIME: Final[str] = (
    "/resource/heatSources/workingTime/totalSystem"
)
BOSCHCOM_ENDPOINT_HS_SUPPLY_TEMP: Final[str] = (
    "/resource/heatSources/actualSupplyTemperature"
)
BOSCHCOM_ENDPOINT_HS_MODULATION: Final[str] = "/resource/heatSources/actualModulation"
# Compressor operating state: off, heating, cooling, dhw, pool, pool_heat,
# defrost or alarm. Cloud only; the K 40 RF Local API answers 403.
BOSCHCOM_ENDPOINT_HS_COMPRESSOR_STATUS: Final[str] = (
    "/resource/heatSources/compressor/status"
)
BOSCHCOM_ENDPOINT_HS_SYSTEM_PRESSURE: Final[str] = (
    "/resource/heatSources/systemPressure"
)
# Heat source status tiles the app's dashboard shows (all in the /heatSources
# refEnum of a K 40, hass#161). Values: eHeater status uses the compressor
# vocabulary (off, heating, dhw, pool, pool_heat, defrost, alarm); chStatus is
# "off" when central heating is idle; the other three are "on"/"off".
BOSCHCOM_ENDPOINT_HS_EHEATER_STATUS: Final[str] = (
    "/resource/heatSources/Source/eHeater/status"
)
BOSCHCOM_ENDPOINT_HS_EMERGENCY_MODE: Final[str] = (
    "/resource/heatSources/currentEmergencyMode"
)
BOSCHCOM_ENDPOINT_HS_STANDBY_MODE: Final[str] = "/resource/heatSources/standbyMode"
BOSCHCOM_ENDPOINT_HS_CH_STATUS: Final[str] = "/resource/heatSources/chStatus"
BOSCHCOM_ENDPOINT_HS_PV_CONTACT_STATE: Final[str] = (
    "/resource/heatSources/pvContactState"
)
# Lifetime energy split per mode, same emonValue shape as totalConsumption
# (values: outputProduced, eheater, compressor; unit kWh), hass#58.
BOSCHCOM_ENDPOINT_HS_CH_CONSUMPTION: Final[str] = (
    "/resource/heatSources/emon/chConsumption"
)
BOSCHCOM_ENDPOINT_HS_DHW_CONSUMPTION: Final[str] = (
    "/resource/heatSources/emon/dhwConsumption"
)
BOSCHCOM_ENDPOINT_HS_COOLING_CONSUMPTION: Final[str] = (
    "/resource/heatSources/emon/coolingConsumption"
)
BOSCHCOM_ENDPOINT_HS_POOL_CONSUMPTION: Final[str] = (
    "/resource/heatSources/emon/poolConsumption"
)
BOSCHCOM_ENDPOINT_HS_ADDITIONAL_HEATER: Final[str] = (
    "/resource/heatSources/additionalHeater/operationMode"
)
# Swimming pool circuit. /resource/pool itself returns {} (not a refEnum), so
# these are fixed absolute paths rather than a discoverable circuit collection.
BOSCHCOM_ENDPOINT_POOL_CURRENT_TEMP: Final[str] = "/resource/pool/currentTemp"
BOSCHCOM_ENDPOINT_POOL_SETPOINT_TEMP: Final[str] = "/resource/pool/setpointTemp"
BOSCHCOM_ENDPOINT_POOL_ENABLED: Final[str] = "/resource/pool/enabled"
BOSCHCOM_ENDPOINT_POOL_ADDITIONAL_HEATER: Final[str] = (
    "/resource/pool/additionalHeater/poolMode"
)
BOSCHCOM_ENDPOINT_HEATING_CIRCUITS: Final[str] = "/resource/heatingCircuits"
BOSCHCOM_ENDPOINT_HC_CONTROL_TYPE: Final[str] = "/controlType"
BOSCHCOM_ENDPOINT_HC_SUWI_MODE: Final[str] = "/currentSuWiMode"
BOSCHCOM_ENDPOINT_HC_HEATCOOL_MODE: Final[str] = "/heatCoolMode"
BOSCHCOM_ENDPOINT_HC_HEATING_TYPE: Final[str] = "/heatingType"
BOSCHCOM_ENDPOINT_HC_OPERATION_MODE: Final[str] = "/operationMode"
BOSCHCOM_ENDPOINT_HC_ROOM_TEMP: Final[str] = "/roomtemperature"
BOSCHCOM_ENDPOINT_HC_CURRENT_ROOM_SETPOINT: Final[str] = "/currentRoomSetpoint"
BOSCHCOM_ENDPOINT_HC_MANUAL_ROOM_SETPOINT: Final[str] = "/manualRoomSetpoint"
BOSCHCOM_ENDPOINT_HC_COOLING_ROOM_TEMP_SETPOINT: Final[str] = (
    "/cooling/roomTempSetpoint"
)
BOSCHCOM_ENDPOINT_HC_COOLING_OPERATION_MODE: Final[str] = "/cooling/operationMode"
BOSCHCOM_ENDPOINT_HC_ACTUAL_HUMIDITY: Final[str] = "/actualHumidity"
BOSCHCOM_ENDPOINT_DHW_CIRCUITS: Final[str] = "/resource/dhwCircuits"
BOSCHCOM_ENDPOINT_DWH_OPERATION_MODE: Final[str] = "/operationMode"
BOSCHCOM_ENDPOINT_DWH_ACTUAL_TEMP: Final[str] = "/actualTemp"
BOSCHCOM_ENDPOINT_DWH_TEMP_LEVEL: Final[str] = "/temperatureLevels"
BOSCHCOM_ENDPOINT_DWH_TEMP_LEVEL_HIGH: Final[str] = "/temperatureLevels/high"
BOSCHCOM_ENDPOINT_DWH_TEMP_LEVEL_MANUAL: Final[str] = "/manualsetpoint"
BOSCHCOM_ENDPOINT_DWH_SAFETY_TEMP: Final[str] = "/safetyTemperature"
BOSCHCOM_ENDPOINT_DWH_CURRENT_TEMP_LEVEL: Final[str] = "/currentTemperatureLevel"
BOSCHCOM_ENDPOINT_DWH_CHARGE: Final[str] = "/charge"
BOSCHCOM_ENDPOINT_DWH_CHARGE_REMAINING_TIME: Final[str] = "/chargeRemainingTime"
BOSCHCOM_ENDPOINT_DWH_CHARGE_DURATION: Final[str] = "/chargeDuration"
BOSCHCOM_ENDPOINT_DWH_CHARGE_SETPOINT: Final[str] = "/singleChargeSetpoint"
BOSCHCOM_ENDPOINT_DWH_AIRBOX: Final[str] = "/sensor/airBoxTemperature"
BOSCHCOM_ENDPOINT_DWH_FAN_SPEED: Final[str] = "/sensor/fanSpeed"
BOSCHCOM_ENDPOINT_DWH_INLET_TEMP: Final[str] = "/inletTemperature"
BOSCHCOM_ENDPOINT_DWH_OUTLET_TEMP: Final[str] = "/outletTemperature"
BOSCHCOM_ENDPOINT_DWH_WATER_FLOW: Final[str] = "/sensor/waterFlow"
BOSCHCOM_ENDPOINT_DWH_HOT_WATER_SYSTEM: Final[str] = "/hotWaterSystem"
BOSCHCOM_ENDPOINT_DWH_STATE: Final[str] = "/state"
BOSCHCOM_ENDPOINT_DWH_EXTRA_DHW: Final[str] = "/extraDhw"
BOSCHCOM_ENDPOINT_DWH_EXTRA_DHW_DURATION: Final[str] = "/extraDhwDuration"
BOSCHCOM_ENDPOINT_DWH_THERMAL_DISINFECT_STATE: Final[str] = "/thermalDisinfect/state"
BOSCHCOM_ENDPOINT_DWH_THERMAL_DISINFECT_TIME: Final[str] = "/thermalDisinfect/time"
BOSCHCOM_ENDPOINT_DWH_THERMAL_DISINFECT_WEEKDAY: Final[str] = (
    "/thermalDisinfect/weekDay"
)
BOSCHCOM_ENDPOINT_DWH_THERMAL_DISINFECT_LAST_RESULT: Final[str] = (
    "/thermalDisinfect/lastResult"
)

BOSCHCOM_ENDPOINT_VENTILATION: Final[str] = "/resource/ventilation"
BOSCHCOM_ENDPOINT_VENTILATION_QUALITY: Final[str] = "/maxIndoorAirQuality"
BOSCHCOM_ENDPOINT_VENTILATION_OPERATION_MODE: Final[str] = "/operationMode"
BOSCHCOM_ENDPOINT_VENTILATION_HUMIDITY: Final[str] = "/maxRelativeHumidity"
BOSCHCOM_ENDPOINT_VENTILATION_FAN: Final[str] = "/exhaustFanLevel"
BOSCHCOM_ENDPOINT_VENTILATION_SUPPLY_TEMP: Final[str] = "/sensors/supplyTemp"
BOSCHCOM_ENDPOINT_VENTILATION_OUTDOOR_TEMP: Final[str] = "/sensors/outdoorTemp"
BOSCHCOM_ENDPOINT_VENTILATION_EXHAUST_TEMP: Final[str] = "/sensors/exhaustTemp"
BOSCHCOM_ENDPOINT_VENTILATION_EXTRACT_TEMP: Final[str] = "/sensors/extractTemp"
BOSCHCOM_ENDPOINT_VENTILATION_INTERNAL_QUALITY: Final[str] = (
    "/sensors/internalAirQuality"
)
BOSCHCOM_ENDPOINT_VENTILATION_INTERNAL_HUMIDITY: Final[str] = (
    "/sensors/internalHumidity"
)
BOSCHCOM_ENDPOINT_VENTILATION_SUMMER_ENABLE: Final[str] = "/summerBypass/enable"
BOSCHCOM_ENDPOINT_VENTILATION_SUMMER_DURATION: Final[str] = "/summerBypass/duration"
BOSCHCOM_ENDPOINT_VENTILATION_SUMMER_FLAP_POWER: Final[str] = "/summerBypass/flapPower"
BOSCHCOM_ENDPOINT_VENTILATION_SUMMER_MIN_SUPPLY: Final[str] = (
    "/summerBypass/minSupplyTemperature"
)
BOSCHCOM_ENDPOINT_VENTILATION_SUMMER_PASSIVE_COOLING: Final[str] = (
    "/summerBypass/passiveCoolingSetpoint"
)
BOSCHCOM_ENDPOINT_VENTILATION_DEMAND_QUALITY: Final[str] = "/demand/indoorAirQuality"
BOSCHCOM_ENDPOINT_VENTILATION_DEMAND_HUMIDITY: Final[str] = "/demand/relativeHumidity"
BOSCHCOM_ENDPOINT_VENTILATION_FILTER_REMAINING_TIME: Final[str] = (
    "/filter/remainingTime"
)

BOSCHCOM_ENDPOINT_ZONES: Final[str] = "/resource/zones"
BOSCHCOM_ENDPOINT_ZONE_TEMP_ACTUAL: Final[str] = "/temperatureActual"
BOSCHCOM_ENDPOINT_ZONE_MANUAL_TEMP_HEATING: Final[str] = "/manualTemperatureHeating"
BOSCHCOM_ENDPOINT_ZONE_USER_MODE: Final[str] = "/userMode"
BOSCHCOM_ENDPOINT_ZONE_SETPOINT_TEMP_HEATING: Final[str] = "/temperatureHeatingSetpoint"
# Setpoint override while a zone follows its clock program (rrc2). The app
# writes this, not manualTemperatureHeating, when the zone is in clock mode;
# 0 means no override.
BOSCHCOM_ENDPOINT_ZONE_CLOCK_OVERRIDE_TEMP_HEATING: Final[str] = (
    "/clockOverride/temperatureHeating"
)

BOSCHCOM_ENDPOINT_HC_MAX_SUPPLY: Final[str] = "/maxSupply"
BOSCHCOM_ENDPOINT_HC_MIN_SUPPLY: Final[str] = "/minSupply"
BOSCHCOM_ENDPOINT_HC_HEAT_CURVE_MAX: Final[str] = "/heatCurveMax"
BOSCHCOM_ENDPOINT_HC_HEAT_CURVE_MIN: Final[str] = "/heatCurveMin"
BOSCHCOM_ENDPOINT_HC_SUPPLY_TEMP_SETPOINT: Final[str] = "/supplyTemperatureSetpoint"
BOSCHCOM_ENDPOINT_HC_NIGHT_SWITCH_MODE: Final[str] = "/nightSwitchMode"
BOSCHCOM_ENDPOINT_HC_CONTROL: Final[str] = "/control"
BOSCHCOM_ENDPOINT_HC_NIGHT_THRESHOLD: Final[str] = "/nightThreshold"
BOSCHCOM_ENDPOINT_HC_ROOM_INFLUENCE: Final[str] = "/roomInfluence"
BOSCHCOM_ENDPOINT_HC_MAX_FLOW_TEMP: Final[str] = "/maxFlowTemp"
BOSCHCOM_ENDPOINT_HC_SUWI_THRESHOLD: Final[str] = "/suWiThreshold"
BOSCHCOM_ENDPOINT_HC_ACTUAL_SUPPLY_TEMP: Final[str] = "/actualSupplyTemp"
BOSCHCOM_ENDPOINT_HC_OPERATING_SEASON: Final[str] = "/operatingSeason"
BOSCHCOM_ENDPOINT_HC_TYPE: Final[str] = "/type"
BOSCHCOM_ENDPOINT_HC_TYPE_ROOM_CONTROL: Final[str] = "/typeRoomControl"

BOSCHCOM_ENDPOINT_HS_FLAME: Final[str] = "/resource/heatSources/flameIndication"
BOSCHCOM_ENDPOINT_HS_INFO: Final[str] = "/resource/heatSources/info"
BOSCHCOM_ENDPOINT_HS_TOTAL_NUMBER_OF_STARTS: Final[str] = (
    "/resource/heatSources/numberOfStarts"
)
BOSCHCOM_ENDPOINT_HS_ACTUAL_POWER: Final[str] = "/resource/heatSources/hs1/actualPower"
BOSCHCOM_ENDPOINT_HS_POWER_PERCENTAGE: Final[str] = (
    "/resource/heatSources/hs1/powerPercentage"
)
BOSCHCOM_ENDPOINT_HS_OPERATION_HOURS: Final[str] = (
    "/resource/heatSources/hs1/operationHours"
)
BOSCHCOM_ENDPOINT_HS_ELECTRICITY_TOTAL_CONSUMPTION: Final[str] = (
    "/resource/heatSources/electricityTotalConsumption"
)
BOSCHCOM_ENDPOINT_DWH_WATER_TOTAL_CONSUMPTION: Final[str] = (
    "/resource/dhwCircuits/waterTotalConsumption"
)

BOSCHCOM_ENDPOINT_SYSTEM_HEALTH_STATUS: Final[str] = "/resource/system/healthStatus"
BOSCHCOM_ENDPOINT_SYSTEM_BRAND: Final[str] = "/resource/system/brand"

BOSCHCOM_ENDPOINT_ZONE_NAME: Final[str] = "/name"
BOSCHCOM_ENDPOINT_ZONE_ICON: Final[str] = "/icon"

BOSCHCOM_ENDPOINT_ENERGY_HISTORY: Final[str] = "/resource/energy/history"
BOSCHCOM_ENDPOINT_ENERGY_HISTORY_HOURLY: Final[str] = "/resource/energy/historyHourly"
BOSCHCOM_ENDPOINT_ENERGY_HISTORY_ENTRIES: Final[str] = "/resource/energy/historyEntries"
BOSCHCOM_ENDPOINT_ENERGY_GAS_UNIT: Final[str] = "/resource/energy/gas/unit"

BOSCHCOM_ENDPOINT_INDOOR_HUMIDITY: Final[str] = (
    "/resource/system/sensors/humidity/indoor_h1"
)

BOSCHCOM_ENDPOINT_DEVICES: Final[str] = "/resource/devices"
BOSCHCOM_ENDPOINT_CHILD_LOCK: Final[str] = "/thermostat/childLock/enabled"
BOSCHCOM_ENDPOINT_DEVICE_ROOM_TEMP: Final[str] = "/roomtemperature"
BOSCHCOM_ENDPOINT_DEVICE_HUMIDITY: Final[str] = "/actualHumidity"
BOSCHCOM_ENDPOINT_DEVICE_SGTIN: Final[str] = "/sgtin"
BOSCHCOM_ENDPOINT_DEVICE_TYPE: Final[str] = "/type"
BOSCHCOM_ENDPOINT_DEVICE_SIGNAL: Final[str] = "/signal"
BOSCHCOM_ENDPOINT_DEVICE_RF_STATUS: Final[str] = "/rfConnectionStatus"
BOSCHCOM_ENDPOINT_DEVICE_BATTERY: Final[str] = "/battery"
BOSCHCOM_ENDPOINT_DEVICE_ZONE_ID: Final[str] = "/zoneId"
BOSCHCOM_ENDPOINT_DEVICE_ASSIGNED_HC: Final[str] = "/assignedHC"
BOSCHCOM_ENDPOINT_DEVICE_OPERATION_MODE: Final[str] = "/operationMode"
BOSCHCOM_ENDPOINT_DEVICE_CURRENT_ROOM_SETPOINT: Final[str] = "/currentRoomSetpoint"

# Commodule (wallbox/EV charger) endpoints
BOSCHCOM_ENDPOINT_CP: Final[str] = "/resource/rest/v1"
BOSCHCOM_ENDPOINT_CP_CONF: Final[str] = "/conf"
BOSCHCOM_ENDPOINT_CP_INFO: Final[str] = "/info"
BOSCHCOM_ENDPOINT_CP_TELEMETRY: Final[str] = "/telemetry"
BOSCHCOM_ENDPOINT_CP_CHARGELOG: Final[str] = "/chargelog"
BOSCHCOM_ENDPOINT_CP_CONF_PRICE: Final[str] = "/conf/price"
BOSCHCOM_ENDPOINT_CP_CONF_LOCKED: Final[str] = "/conf/locked"
BOSCHCOM_ENDPOINT_CP_CONF_AUTH: Final[str] = "/conf/auth"
BOSCHCOM_ENDPOINT_CP_CONF_RFID_SECURE: Final[str] = "/conf/rfid/secure"
BOSCHCOM_ENDPOINT_CP_CONF_CHARGING_STRATEGY: Final[str] = "/conf/chargingStrategy"
BOSCHCOM_ENDPOINT_CP_CMD_AUTHENTICATE: Final[str] = "/cmd/authenticate"
BOSCHCOM_ENDPOINT_CP_CMD_START: Final[str] = "/cmd/start"
BOSCHCOM_ENDPOINT_CP_CMD_PAUSE: Final[str] = "/cmd/pause"
BOSCHCOM_ENDPOINT_CP_CMD_LIMIT: Final[str] = "/cmd/limit"
BOSCHCOM_ENDPOINT_ETH0_STATE: Final[str] = "/resource/gateway/eth0/state"
BOSCHCOM_ENDPOINT_WIFI_STATE: Final[str] = "/resource/gateway/wifi/state"

# Icom-specific endpoints (subset of K40 namespace plus a few extras).
BOSCHCOM_ENDPOINT_SOLAR_CIRCUITS: Final[str] = "/resource/solarCircuits"
BOSCHCOM_ENDPOINT_SOLAR_COLLECTOR_TEMP: Final[str] = "/collectorTemperature"
BOSCHCOM_ENDPOINT_SOLAR_YIELD: Final[str] = "/solarYield"
BOSCHCOM_ENDPOINT_SOLAR_TANK_TEMP: Final[str] = "/dhwTankTemperature"
BOSCHCOM_ENDPOINT_SOLAR_TANK_BOTTOM_TEMP: Final[str] = "/dhwTankBottomTemperature"
BOSCHCOM_ENDPOINT_SOLAR_MAX_CYLINDER_TEMP: Final[str] = "/maxCylinderTemperature"
BOSCHCOM_ENDPOINT_SYSTEM_BUS: Final[str] = "/resource/system/bus"
BOSCHCOM_ENDPOINT_SYSTEM_HOLIDAY_MODES: Final[str] = "/resource/system/holidayModes"
BOSCHCOM_ENDPOINT_SYSTEM_HOLIDAY_MODE: Final[str] = "/resource/system/holidayMode"
BOSCHCOM_ENDPOINT_HM_DHW_MODE: Final[str] = "/dhwMode"
BOSCHCOM_ENDPOINT_HM_HC_MODE: Final[str] = "/hcMode"
BOSCHCOM_ENDPOINT_HM_FIX_TEMP: Final[str] = "/fixTemperature"
BOSCHCOM_ENDPOINT_HM_START_STOP: Final[str] = "/startStop"
BOSCHCOM_ENDPOINT_HC_HOLIDAY_ACTIVATED: Final[str] = "/holidayMode/activated"
BOSCHCOM_ENDPOINT_HC_TEMPERATURE_LEVELS: Final[str] = "/temperatureLevels"
BOSCHCOM_ENDPOINT_HC_TEMP_LEVELS_COMFORT2: Final[str] = "/temperatureLevels/comfort2"
BOSCHCOM_ENDPOINT_HC_TEMP_LEVELS_ECO: Final[str] = "/temperatureLevels/eco"
BOSCHCOM_ENDPOINT_HC_SWITCH_PROGRAM_A: Final[str] = "/switchPrograms/A"
BOSCHCOM_ENDPOINT_HC_SWITCH_PROGRAM_B: Final[str] = "/switchPrograms/B"
BOSCHCOM_ENDPOINT_HC_ACTIVE_SWITCH_PROGRAM: Final[str] = "/activeSwitchProgram"
BOSCHCOM_ENDPOINT_HC_SWITCH_PROGRAM_MODE: Final[str] = "/switchProgramMode"
BOSCHCOM_ENDPOINT_HC_TEMPORARY_ROOM_SETPOINT: Final[str] = "/temporaryRoomSetpoint"
BOSCHCOM_ENDPOINT_HC_SUWI_SWITCH_MODE: Final[str] = "/suWiSwitchMode"
BOSCHCOM_ENDPOINT_DHW_HOLIDAY_ACTIVATED: Final[str] = "/holidayMode/activated"
BOSCHCOM_ENDPOINT_DHW_CURRENT_SETPOINT: Final[str] = "/currentSetpoint"

BOSCHCOM_ENDPOINT_RRC2_GATEWAY_UUID: Final[str] = "/resource/gateway/uuid"
BOSCHCOM_ENDPOINT_RRC2_GATEWAY_TIME: Final[str] = "/resource/gateway/time/current"
BOSCHCOM_ENDPOINT_RRC2_GATEWAY_TIMEZONE: Final[str] = "/resource/gateway/time/timeZone"
BOSCHCOM_ENDPOINT_RRC2_GATEWAY_WIFI_RSSI: Final[str] = "/resource/gateway/wifi/rssi"
BOSCHCOM_ENDPOINT_RRC2_SYSTEM_LOCATION: Final[str] = (
    "/resource/system/location/coordinates"
)

ATTR_NOTIFICATIONS: Final[str] = "notifications"
ATTR_FIRMWARE: Final[str] = "fw"
ATTR_MODE: Final[str] = "operationMode"
ATTR_SPEED: Final[str] = "fanSpeed"
ATTR_HORIZONTAL: Final[str] = "airFlowHorizontal"
ATTR_VERTICAL: Final[str] = "airFlowVertical"
ATTR_TEMP: Final[str] = "temperatureSetpoint"
ATTR_ROOM_TEMP: Final[str] = "roomTemperature"
ATTR_AIR_PURIFICATION: Final[str] = "airPurificationMode"
ATTR_FULL_POWER: Final[str] = "fullPowerMode"
ATTR_ECO_MODE: Final[str] = "ecoMode"
ATTR_TIMERS_ON: Final[str] = "timersOn"
ATTR_TIMERS_OFF: Final[str] = "timersOff"

DEFAULT_TIMEOUT: Final[ClientTimeout] = ClientTimeout(total=15)
# /bulk POSTs. PointT gives up on a resource the gateway has not answered after
# about 15 s and still replies, with 406 for that resource, at ~15.5-16 s
# (measured on a CT200, bosch-homecom-hass#246). A 15 s client timeout cut
# that partial answer off and failed the whole update instead; waiting past
# PointT's own deadline turns a slow resource into one missing value.
BULK_TIMEOUT: Final[ClientTimeout] = ClientTimeout(total=30)
# SingleKey ID token requests. A refresh token is single-use: once SingleKey
# has received the request it is spent, even if its answer never arrives.
# Giving up on a slow answer therefore loses the session, and the retry with
# the old token is refused, so these requests wait longer than API reads.
TOKEN_TIMEOUT: Final[ClientTimeout] = ClientTimeout(total=60)

URLENCODED: Final[int] = 2
JSON: Final[int] = 1

# Higher concurrency will run into internal queues and rate limits
MAX_CONCURRENT: Final[int] = 3

# Maximum number of resource paths per bulk API request
MAX_BULK_ENDPOINTS: Final[int] = 30

# --- Bacon (Matter-commissioned) backend: MQTT device-shadow ----------------
BACON_RAC_TYPE: Final[str] = "bacon_rac"
# Air purifiers (Air 4000i and relatives) share the bacon backend and protocol.
# Discovery returns bare serials, so this type is only known after connecting
# and reading ``topics/info`` (see ``bacon.classify_bacon_device``).
BACON_AP_TYPE: Final[str] = "bacon_ap"
# Dehumidifiers (Dry 4000i/6000i/8000i), new in HomeCom Easy 6.0.0
# (BaconDeviceModel.Dehumidifier). Told apart the same way (bosch-homecom-hass#248).
BACON_DH_TYPE: Final[str] = "bacon_dh"
BACON_DEVICE_TYPES: Final[tuple[str, ...]] = (
    BACON_RAC_TYPE,
    BACON_AP_TYPE,
    BACON_DH_TYPE,
)
BACON_MQTT_PORT: Final[int] = 443
BACON_WS_PATH: Final[str] = "/mqtt"
BACON_USER_AGENT: Final[str] = "DashApp/4.0.0 (Android-Release)"
# The bacon backend is region-scoped. The HomeCom Easy 4.0.0 app hardcodes
# eu-central-1 ("euc1"); a US region ("use1") also exists. Exposed as a default
# so another region only needs a different value (no code change).
BACON_DEFAULT_REGION: Final[str] = "euc1"
BACON_KNOWN_REGIONS: Final[tuple[str, ...]] = ("euc1", "use1")
BACON_HOST_TEMPLATE: Final[str] = "{service}.{region}.bacon.bosch-tt-cw.com"


# --- K 40 RF Local API (LAN, read-only) -------------------------------------
# Documented at https://github.com/bosch-home-comfort/api-docs
# Verified against a K 40 RF on firmware 15.00.01 (Compress CS5800iAW 12).

# The gateway serves authentication and resources on two different ports. A
# working token request on LOCAL_AUTH_PORT says nothing about connectivity to
# LOCAL_API_PORT.
LOCAL_AUTH_PORT: Final[int] = 9442
LOCAL_API_PORT: Final[int] = 9443

# mDNS service used to discover gateways on the LAN. The TXT record carries
# txtvers, authport, model, brand, uuid, serial, auth_version and base_url; the
# uuid equals the cloud gatewayId, so a discovered gateway can be matched to an
# existing cloud config entry.
LOCAL_ZEROCONF_TYPE: Final[str] = "_hvac-open-api._tcp.local."

LOCAL_ENDPOINT_TOKEN: Final[str] = "/auth/token"  # noqa: S105 - URL path, not a secret
LOCAL_ENDPOINT_REVOKE: Final[str] = "/auth/revoke"

# Minimum gateway firmware exposing the Local API.
LOCAL_MIN_FIRMWARE: Final[str] = "15.00.01"

# The gateway serialises requests internally. Measured on a 44-resource poll:
# sequential 2.32 s (52 ms median per GET), 2 workers 1.53 s (66 ms), 4 workers
# 1.53 s but 134 ms per GET, 8 workers 2.18 s with a 1819 ms outlier. Beyond two
# workers per-request latency grows faster than wall-clock improves, so keep
# this at 2.
LOCAL_MAX_CONCURRENT: Final[int] = 2

# A local 404 is structural ("this system has no pool"), not transient like a
# cloud 404, so it is cached for the lifetime of the client rather than for a
# TTL.
LOCAL_RESOURCE_NOT_FOUND: Final[str] = "__not_found__"

# A gateway on the LAN answers in ~50 ms (measured p90 77 ms), so the 15 s cloud
# default is far too generous here: it only delays discovering that the gateway
# has gone away. 8 s still tolerates a badly congested network.
LOCAL_TIMEOUT: Final[ClientTimeout] = ClientTimeout(total=8)

# Hard ceiling on one full poll. Without it an unreachable gateway costs
# (resources / concurrency) x timeout before failing -- for the default poll set
# that is several minutes, which would stall a consumer's update cycle. The poll
# also fails fast on the first transport error, so this is a backstop rather than
# the primary mechanism.
LOCAL_UPDATE_BUDGET: Final[float] = 30.0

# How long a local 404/403 is remembered before the path is probed again. A
# missing resource is usually structural ("this system has no pool"), but a
# gateway also answers 404 for resources it has not discovered yet while it
# scans the appliance bus after a reboot, and hardware can be added later. A
# re-probe costs one ~17 ms request, so an hour keeps the cache useful without
# making a boot-time 404 permanent until the consumer restarts.
LOCAL_UNSUPPORTED_TTL: Final[float] = 3600.0

# Resources polled on every local update, mirroring what the cloud K40 client
# gathers plus the local-only extras (real electrical power, refrigerant
# circuit, per-mode counters). Unsupported paths drop out after the first poll
# via the 404 cache, so this list can stay generous.
# The gateway's module inventory: model, firmware and bus identity of the
# appliance, its outdoor unit, the gateway itself and so on. Static, so it is
# read on demand (HomeComK40Local.async_get_modules), not on every poll.
LOCAL_SYSTEM_INFO_RESOURCE: Final[str] = "/system/basicInfo"
# ModuleHwIdentStr of the gateway's own entry in that inventory.
LOCAL_GATEWAY_HW_IDENT: Final[str] = "K40RF"

LOCAL_POLL_RESOURCES: Final[tuple[str, ...]] = (
    # gateway / system identity
    "/gateway/versionFirmware",
    "/gateway/brand",
    "/system/type",
    "/system/bus",
    "/notifications",
    # outdoor / system sensors
    "/system/sensors/temperatures/outdoor_t1",
    "/system/powerLimitation/active",
    "/system/powerConstraints/silentMode/status",
    # heat sources (aggregate)
    "/heatSources/actualHeatDemand",
    "/heatSources/actualModulation",
    "/heatSources/actualSupplyTemperature",
    "/heatSources/returnTemperature",
    "/heatSources/currentSupplySetpoint",
    "/heatSources/systemPressure",
    "/heatSources/numberOfStarts",
    "/heatSources/workingTime/totalSystem",
    "/heatSources/flameStatus",
    "/heatSources/emStatus",
    "/heatSources/dhw/cylinderTemperature",
    "/heatSources/Source/eHeater/status",
    # heat sources: local-only electrical power
    "/heatSources/compressor/powerElecActual",
    "/heatSources/eHeater/powerElecActual",
    "/heatSources/additionalHeater/flowTemp",
    # energy monitoring
    "/heatSources/emon/chConsumption",
    "/heatSources/emon/dhwConsumption",
    "/heatSources/emon/totalConsumption",
    # heat source hs1: per-mode counters + refrigerant circuit
    "/heatSources/hs1/heatPumpType",
    "/heatSources/hs1/numberOfStarts",
    "/heatSources/hs1/workingTime",
    "/heatSources/hs1/oduFanSpeed",
    "/heatSources/hs1/pumpVolumeFlow",
    # The hs1 pump flow sits on its LOW_FLOW marker (65535) for hours on some
    # K 40 RF systems while this heating-circuit signal carries the measured
    # flow (bosch-homecom-hass#225). Not every gateway has it: a mixed hc1
    # answers 404, which the unsupported cache then skips.
    "/signals/SRC.HC1.FlowCtrl.PumpVolumeFlow",
    "/heatSources/hs1/refrigerant/status",
    # Speed of the heat source's own pump (PC0), in % (bosch-homecom-hass#240).
    "/heatSources/hs1/refrigerant/heatCarrierPumpSpeed",
    # Undocumented signal in kW. Despite its name it is the heat output the
    # appliance calculates: it tracks the emon outputProduced counter, not the
    # compressor's electrical draw (bosch-homecom-hass#240). Gateways without
    # it answer 404, which the unsupported cache then skips.
    "/signals/SRC.CUHP.HP1.CompressorPower",
    "/heatSources/hs1/refrigerant/compressorActualSpeed",
    "/heatSources/hs1/refrigerant/compressorElecPowerActual",
    "/heatSources/hs1/refrigerant/compressorTemp",
    "/heatSources/hs1/refrigerant/hotGasTemp",
    "/heatSources/hs1/refrigerant/suctionGasTemp",
    "/heatSources/hs1/refrigerant/highPressureTemp",
    "/heatSources/hs1/refrigerant/lowPressureTemp",
    "/heatSources/hs1/supplyFlowCondenserTemp",
    # domestic hot water
    "/dhwCircuits/dhw1/actualTemp",
    "/dhwCircuits/dhw1/currentSetpoint",
    "/dhwCircuits/dhw1/currentTemperatureLevel",
    "/dhwCircuits/dhw1/overallStatus",
    "/dhwCircuits/dhw1/chargeRemainingTime",
    "/dhwCircuits/dhw1/tdrunningStatus",
    # heating circuit
    "/heatingCircuits/hc1/overallStatus",
    "/heatingCircuits/hc1/currentRoomSetpoint",
    "/heatingCircuits/hc1/currentSuWiMode",
    "/heatingCircuits/hc1/maxFlowTemp",
    # HC1 supply temperature setpoint, the result of the heating curve. Its
    # state markers OFF_HEAT (0) and OFF_COOL (90) are not setpoints
    # (bosch-homecom-hass#240). Undocumented; 404 where absent.
    "/signals/SC.HC1.FlowTempSetp",
    "/heatingCircuits/hc1/pumpStatus",
    "/heatingCircuits/hc2/pumpStatus",
    "/heatingCircuits/hc3/pumpStatus",
    "/heatingCircuits/hc4/pumpStatus",
)

# DHW mode is not a resource on the Local API: there is no
# /dhwCircuits/{id}/operationMode. It can only be derived from overallStatus,
# whose values map onto the cloud operationMode vocabulary as follows. Verified
# by driving the mode through the cloud and observing the local resource.
LOCAL_DHW_STATUS_TO_MODE: Final[dict[str, str]] = {
    "manual_off": "Off",
    "manual_on_eco": "eco",
    "manual_on_low": "low",
    "manual_on_high": "high",
    "auto": "ownprogram",
}

# Recording sample rates are exact, case-sensitive ISO-8601 duration tokens.
# "1h" is rejected with 400.
LOCAL_SAMPLE_RATES: Final[tuple[str, ...]] = ("PT1H", "P1D", "P1M", "all")
