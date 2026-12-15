"""End-to-end test harness for the west-gold-eagle pipeline.

Three cases cover the full path with no live services:

1. Pre-CVE -> CVE deterministic UUIDv5 identity resolution with CISA
   SSVC ``Act`` triage gating embedded in the STIX 2.1 bundle.
2. Mock Shodan surface correlation + PostGIS enrichment feeding STIX
   2.1 Indicator injection into a fake OpenCTI helper.
3. OpenVEX ``not_affected`` suppression: confidence 0 in the bundle and
   zero enrichment (Shodan is never queried, nothing is written).

Run: ``python -m pytest tests/test_pipeline.py -v``
(or ``docker compose run --rm test``).
"""

import asyncio
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import opencti_enrichment_worker as worker
from stix_transformer import (
    GOLD_EAGLE_EXT_ID,
    generate_deterministic_vuln_id,
    should_enrich,
    transform_goldeagle_vex_to_stix,
)

CPE = "cpe:2.3:a:libmodbus:libmodbus-rtu-gw:3.1.8:*:*:*:*:*:*:*"
PURL = "pkg:generic/libmodbus-rtu-gw@3.1.8"
AST_HASH = "sha256:9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"


def make_payload(**overrides):
    payload = {
        "gold_eagle_id": "GE-2026-08914",
        "cve_id": None,  # Pre-CVE: AI discovery, no CVE minted yet
        "summary": "Heap buffer overflow in an industrial Modbus TCP parser.",
        "target": {
            "name": "libmodbus-rtu-gw",
            "version": "3.1.8",
            "purl": PURL,
            "cpe": CPE,
        },
        "ai_telemetry": {
            "sarif_ast_hash": AST_HASH,
            "poc_sandbox_verified": True,
            "confidence_score": 0.92,
        },
        "vex": {"status": "affected", "justification": None},
        "triage": {"ssvc_decision": "Act"},
    }
    payload.update(overrides)
    return payload


def bundle_objects(bundle):
    return {obj.type: obj for obj in bundle.objects}


def event_from_bundle(bundle):
    """Shape a transformer bundle the way the worker consumes an event."""
    objects = bundle_objects(bundle)
    vuln = objects["vulnerability"]
    software = objects["software"]
    return {
        "vulnerability": {
            "id": vuln.id,
            "name": vuln.name,
            "extensions": {GOLD_EAGLE_EXT_ID: dict(vuln.extensions[GOLD_EAGLE_EXT_ID])},
        },
        "affected_software": [{"cpe": software.cpe}],
    }


class FakeOpenCTIHelper:
    """Records indicator/relationship writes instead of calling OpenCTI."""

    def __init__(self):
        self.indicators = []
        self.relationships = []
        self.errors = []
        outer = self

        class _IndicatorAPI:
            @staticmethod
            def create(**kwargs):
                outer.indicators.append(kwargs)
                return {"id": f"indicator--fake-{len(outer.indicators)}"}

        class _RelationshipAPI:
            @staticmethod
            def create(**kwargs):
                outer.relationships.append(kwargs)
                return {"id": f"relationship--fake-{len(outer.relationships)}"}

        class _API:
            indicator = _IndicatorAPI()
            relationship = _RelationshipAPI()

        self.api = _API()

    def log_error(self, message):
        self.errors.append(message)


def test_pre_cve_to_cve_uuidv5_resolution_and_ssvc_act_triage():
    pre_cve = bundle_objects(transform_goldeagle_vex_to_stix(make_payload()))

    post_cve_payload = make_payload(cve_id="CVE-2026-12345")
    # Identity inputs arrive with different casing/whitespace post-CVE;
    # canonicalization must still resolve to the same vulnerability.
    post_cve_payload["target"] = dict(
        post_cve_payload["target"], purl=f"  {PURL.upper()} "
    )
    post_cve = bundle_objects(transform_goldeagle_vex_to_stix(post_cve_payload))

    expected_id = generate_deterministic_vuln_id(PURL, AST_HASH)
    assert pre_cve["vulnerability"].id == expected_id
    assert post_cve["vulnerability"].id == expected_id
    assert pre_cve["software"].id == post_cve["software"].id
    assert pre_cve["relationship"].id == post_cve["relationship"].id
    assert pre_cve["relationship"].relationship_type == "affects"
    assert pre_cve["relationship"].source_ref == expected_id
    assert pre_cve["relationship"].target_ref == pre_cve["software"].id

    # Names/references track the mutable ids; the STIX id does not.
    assert pre_cve["vulnerability"].name == "GE-2026-08914 (Pre-CVE)"
    assert post_cve["vulnerability"].name == "CVE-2026-12345"
    assert [r.source_name for r in pre_cve["vulnerability"].external_references] == [
        "cisa-gold-eagle"
    ]
    assert [r.source_name for r in post_cve["vulnerability"].external_references] == [
        "cisa-gold-eagle",
        "cve",
    ]

    # SSVC Act triage + affected + sandbox-verified PoC gates confidence up.
    ext = pre_cve["vulnerability"].extensions[GOLD_EAGLE_EXT_ID]
    assert ext["vex_status"] == "affected"
    assert ext["ssvc_decision"] == "Act"
    assert pre_cve["vulnerability"].confidence == 92
    assert should_enrich(ext["vex_status"], ext["ssvc_decision"]) is True
    assert should_enrich("affected", "Track") is False
    assert should_enrich("not_affected", "Act") is False


def test_mock_shodan_correlation_and_stix_indicator_injection(monkeypatch):
    # Importing the worker must not construct the OpenCTI helper.
    assert worker.helper is None

    shodan_calls = []

    async def fake_shodan(cpe):
        shodan_calls.append(cpe)
        return [
            {"ip_str": "203.0.113.10", "port": 502},
            {"ip_str": "not-an-ip", "port": 502},  # rejected, never patterned
        ]

    async def fake_postgis(ip):
        assert ip == "203.0.113.10"
        return {
            "country": "US",
            "city": "Apple Valley",
            "org": "Example Utility",
            "longitude": -117.185,
            "latitude": 34.5,
            "critical_proximity": "Energy",
        }

    monkeypatch.setattr(worker, "query_shodan_exposures", fake_shodan)
    monkeypatch.setattr(worker, "enrich_via_postgis", fake_postgis)

    bundle = transform_goldeagle_vex_to_stix(make_payload(cve_id="CVE-2026-12345"))
    fake_helper = FakeOpenCTIHelper()
    created = asyncio.run(
        worker.process_incoming_gold_eagle_vulnerability(
            event_from_bundle(bundle), active_helper=fake_helper
        )
    )

    assert created == 1
    assert shodan_calls == [CPE]
    assert len(fake_helper.indicators) == 1
    indicator = fake_helper.indicators[0]
    assert indicator["pattern_type"] == "stix"
    assert indicator["pattern"] == (
        "[ipv4-addr:value = '203.0.113.10' AND network-traffic:dst_port = 502]"
    )
    assert indicator["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert "CVE-2026-12345" in indicator["description"]
    assert "Apple Valley, US (Example Utility)" in indicator["description"]
    assert "Geo-spatial sector proximity risk: Energy" in indicator["description"]

    assert fake_helper.relationships == [
        {
            "fromId": "indicator--fake-1",
            "toId": generate_deterministic_vuln_id(PURL, AST_HASH),
            "relationship_type": "indicates",
        }
    ]
    assert fake_helper.errors == []


def test_openvex_not_affected_suppression(monkeypatch):
    payload = make_payload()
    payload["vex"] = {
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
    }
    # Even SSVC Act cannot resurrect a non-reachable flaw.
    bundle = transform_goldeagle_vex_to_stix(payload)
    vuln = bundle_objects(bundle)["vulnerability"]
    assert vuln.confidence == 0
    assert vuln.extensions[GOLD_EAGLE_EXT_ID]["vex_status"] == "not_affected"
    assert vuln.extensions[GOLD_EAGLE_EXT_ID]["ssvc_decision"] == "Act"

    shodan_calls = []

    async def fake_shodan(cpe):
        shodan_calls.append(cpe)
        return [{"ip_str": "203.0.113.10", "port": 502}]

    monkeypatch.setattr(worker, "query_shodan_exposures", fake_shodan)

    fake_helper = FakeOpenCTIHelper()
    created = asyncio.run(
        worker.process_incoming_gold_eagle_vulnerability(
            event_from_bundle(bundle), active_helper=fake_helper
        )
    )

    assert created == 0
    assert shodan_calls == []  # suppressed before any external query
    assert fake_helper.indicators == []
    assert fake_helper.relationships == []

    # Same suppression for an affected flaw SSVC has not escalated to Act.
    track_event = event_from_bundle(transform_goldeagle_vex_to_stix(make_payload()))
    track_event = copy.deepcopy(track_event)
    track_event["vulnerability"]["extensions"][GOLD_EAGLE_EXT_ID][
        "ssvc_decision"
    ] = "Track"
    created = asyncio.run(
        worker.process_incoming_gold_eagle_vulnerability(
            track_event, active_helper=fake_helper
        )
    )
    assert created == 0
    assert shodan_calls == []
    assert fake_helper.indicators == []
