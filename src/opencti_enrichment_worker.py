"""Module C — OpenCTI enrichment worker.

Gated on VEX ``affected`` + CISA SSVC ``Act``: queries Shodan for exposed
instances of the affected CPE, correlates host IPs against PostGIS
critical-infrastructure proximity, and writes STIX 2.1 Indicators back
into OpenCTI linked to the parent vulnerability.

Importing this module has no side effects and needs no live OpenCTI
credentials: ``OpenCTIConnectorHelper`` is constructed lazily by
``get_helper()`` / ``main()``, never at import time, so the worker can be
imported and unit/end-to-end tested with a fake helper.
"""

import ipaddress
import os

import asyncpg
import httpx
from pycti import OpenCTIConnectorHelper

GOLD_EAGLE_EXT_ID = "extension-definition--a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d"
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
POSTGIS_DSN = os.getenv("POSTGIS_DSN")

# Lazily constructed by get_helper()/main(); stays None on import.
helper = None


def get_helper():
    """Return the process-wide OpenCTI helper, constructing it on first use."""
    global helper
    if helper is None:
        helper = OpenCTIConnectorHelper()
    return helper


def _log_error(active_helper, message: str) -> None:
    log_error = getattr(active_helper, "log_error", None)
    if callable(log_error):
        log_error(message)


async def query_shodan_exposures(cpe: str, api_key: str = None) -> list:
    """Return Shodan host matches for a CPE, or [] when unconfigured/invalid."""
    api_key = SHODAN_API_KEY if api_key is None else api_key
    if not api_key:
        return []
    parts = cpe.split(":")
    if len(parts) < 5:
        return []
    product_query = f'product:"{parts[4]}"'
    if len(parts) >= 6 and parts[5] != "*":
        product_query += f' version:"{parts[5]}"'

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            response = await client.get(
                "https://api.shodan.io/shodan/host/search",
                params={"key": api_key, "query": product_query},
            )
            if response.status_code == 200:
                return response.json().get("matches", [])
        except Exception as err:  # network/parse failure: no exposures, no crash
            _log_error(helper, f"Shodan API call failed: {err}")
    return []


async def enrich_via_postgis(ip: str, dsn: str = None) -> dict:
    """Return PostGIS geo / critical-infrastructure proximity for an IP."""
    dsn = POSTGIS_DSN if dsn is None else dsn
    if not dsn:
        return {}
    conn = None
    try:
        conn = await asyncpg.connect(dsn)
        query = """
            SELECT
                geo.country_code,
                geo.city,
                geo.organization,
                ST_X(geo.geom) as longitude,
                ST_Y(geo.geom) as latitude,
                infra.sector_name,
                ST_Distance(geo.geom, infra.geom) as distance_to_critical_facility
            FROM ip_geolocation geo
            LEFT JOIN critical_infrastructure_facilities infra
              ON ST_DWithin(geo.geom, infra.geom, 5000)
            WHERE geo.ip_network >> $1::inet
            ORDER BY distance_to_critical_facility ASC
            LIMIT 1;
        """
        row = await conn.fetchrow(query, ip)
        if row:
            return {
                "country": row["country_code"],
                "city": row["city"],
                "org": row["organization"],
                "longitude": row["longitude"],
                "latitude": row["latitude"],
                "critical_proximity": row["sector_name"] if row["distance_to_critical_facility"] else "None",
            }
    except Exception as err:  # DB failure: enrichment is best-effort
        _log_error(helper, f"PostGIS Spatial Query failed: {err}")
    finally:
        if conn is not None:
            await conn.close()
    return {}


def _validated_exposure(exp: dict):
    """Return ``(ip, port)`` for a Shodan match, or None if it is unusable.

    The values are interpolated into a STIX pattern, so they are parsed
    strictly (real IP address, integer port in range) instead of trusted.
    """
    try:
        ip = str(ipaddress.ip_address(str(exp.get("ip_str", "")).strip()))
        port = int(exp.get("port"))
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    return ip, port


async def process_incoming_gold_eagle_vulnerability(event_data: dict, active_helper=None) -> int:
    """Enrich one GOLD EAGLE vulnerability event; return indicators created.

    Suppression gate: anything other than VEX ``affected`` + SSVC ``Act``
    (including OpenVEX ``not_affected``) returns 0 without querying Shodan
    or writing to OpenCTI. ``active_helper`` is injectable for testing;
    when omitted the lazily constructed process helper is used.
    """
    vulnerability = (event_data or {}).get("vulnerability") or {}
    extensions = vulnerability.get("extensions", {}) or {}
    ge_ext = extensions.get(GOLD_EAGLE_EXT_ID, {}) or {}

    vex_status = str(ge_ext.get("vex_status", "")).strip().lower()
    ssvc_decision = str(ge_ext.get("ssvc_decision", "")).strip().capitalize()
    if vex_status != "affected" or ssvc_decision != "Act":
        return 0

    if active_helper is None:
        active_helper = get_helper()

    created = 0
    software_nodes = event_data.get("affected_software", []) or []
    for sw in software_nodes:
        cpe = sw.get("cpe")
        if not cpe:
            continue

        exposures = await query_shodan_exposures(cpe)
        for exp in exposures:
            validated = _validated_exposure(exp)
            if validated is None:
                continue
            ip, port = validated
            geo_risk = await enrich_via_postgis(ip)

            indicator_name = f"Vulnerable Exposure - {ip}:{port} Running {cpe}"
            desc_geo_add = ""
            if geo_risk:
                desc_geo_add = (
                    f" Location: {geo_risk['city']}, {geo_risk['country']} ({geo_risk['org']}). "
                    f"Geo-spatial sector proximity risk: {geo_risk['critical_proximity']}."
                )

            indicator = active_helper.api.indicator.create(
                name=indicator_name,
                description=(
                    f"Identified exposed host {ip}:{port} potentially vulnerable to "
                    f"{vulnerability['name']} via Automated GOLD EAGLE enrichment.{desc_geo_add}"
                ),
                pattern_type="stix",
                pattern=f"[ipv4-addr:value = '{ip}' AND network-traffic:dst_port = {port}]",
                x_opencti_main_observable_type="IPv4-Addr",
            )

            active_helper.api.relationship.create(
                fromId=indicator["id"],
                toId=vulnerability["id"],
                relationship_type="indicates",
            )
            created += 1
    return created


def main():
    """Entry point: construct the OpenCTI helper (deferred from import).

    The host connector supplies the event loop / stream subscription and
    calls ``process_incoming_gold_eagle_vulnerability`` per event; running
    this module directly validates the OpenCTI configuration eagerly.
    """
    active_helper = get_helper()
    log_info = getattr(active_helper, "log_info", None)
    if callable(log_info):
        log_info("west-gold-eagle enrichment worker initialized")
    return active_helper


if __name__ == "__main__":
    main()
