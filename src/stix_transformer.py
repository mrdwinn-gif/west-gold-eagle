"""Module A — GOLD EAGLE / CSAF VEX payload -> STIX 2.1 bundle.

Deterministic identity resolution: a vulnerability's STIX id is a UUIDv5
derived only from the component PURL and the root-cause SARIF AST hash.
Mutable tracking names (the GOLD EAGLE id, and later the CVE id) never
enter the seed, so the Pre-CVE and Post-CVE forms of the same disclosure
resolve to the same ``vulnerability--<uuid>`` and merge in place instead
of duplicating graph entities.

Triage gating: VEX status and the CISA SSVC decision are validated
against their closed vocabularies and normalized before they are
embedded in the bundle, so downstream gating (Module C) compares
canonical values only. An unrecognized VEX or SSVC value is rejected
rather than silently treated as actionable.
"""

import uuid
from datetime import datetime, timezone

import stix2

# Define a consistent namespace for deterministic UUIDv5 generation across
# Pre-CVE and Post-CVE states.
WEST_VULN_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
GOLD_EAGLE_EXT_ID = "extension-definition--a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d"

# Closed vocabularies for the gating fields (CSAF/OpenVEX + CISA SSVC).
VEX_STATUSES = frozenset({"affected", "not_affected", "under_investigation"})
SSVC_DECISIONS = frozenset({"Track", "Attend", "Act"})


def _require_text(value, field: str) -> str:
    """Return ``value`` stripped, rejecting missing/blank/non-string input."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def normalize_vex_status(value) -> str:
    """Validate and canonicalize a CSAF/OpenVEX status."""
    status = _require_text(value, "vex.status").lower()
    if status not in VEX_STATUSES:
        raise ValueError(
            f"vex.status {value!r} is not one of {sorted(VEX_STATUSES)}"
        )
    return status


def normalize_ssvc_decision(value) -> str:
    """Validate and canonicalize a CISA SSVC decision (Track/Attend/Act)."""
    decision = _require_text(value, "triage.ssvc_decision").capitalize()
    if decision not in SSVC_DECISIONS:
        raise ValueError(
            f"triage.ssvc_decision {value!r} is not one of {sorted(SSVC_DECISIONS)}"
        )
    return decision


def should_enrich(vex_status, ssvc_decision) -> bool:
    """SSVC/VEX pre-execution gate shared with the enrichment worker.

    Only a reachable flaw (``affected``) that SSVC triage has escalated
    to ``Act`` may trigger external-surface enrichment. ``not_affected``
    is always suppressed, whatever the SSVC decision says.
    """
    return (
        normalize_vex_status(vex_status) == "affected"
        and normalize_ssvc_decision(ssvc_decision) == "Act"
    )


def generate_deterministic_vuln_id(purl: str, ast_hash: str) -> str:
    """
    Generates a deterministic STIX 2.1 Vulnerability ID based on component
    PURL and root-cause AST hash rather than mutable CVE/GE tracking names.

    The canonical seed is unchanged from the original scheme
    (``"<purl>::<ast_hash>"``, stripped and lower-cased), so ids minted
    before this hardening still resolve to the same vulnerability.
    """
    canonical_seed = (
        f"{_require_text(purl, 'target.purl').lower()}"
        f"::{_require_text(ast_hash, 'ai_telemetry.sarif_ast_hash').lower()}"
    )
    deterministic_uuid = uuid.uuid5(WEST_VULN_NAMESPACE, canonical_seed)
    return f"vulnerability--{deterministic_uuid}"


def transform_goldeagle_vex_to_stix(advisory_payload: dict) -> stix2.Bundle:
    """
    Transforms a GOLD EAGLE / CSAF VEX JSON payload into a STIX 2.1 Bundle
    with VEX exploitability gating and deterministic identity resolution.
    """
    if not isinstance(advisory_payload, dict):
        raise ValueError("advisory_payload must be a dict")

    ge_id = _require_text(advisory_payload.get("gold_eagle_id"), "gold_eagle_id")
    cve_raw = advisory_payload.get("cve_id")  # May be None during initial AI discovery
    cve_id = _require_text(cve_raw, "cve_id").upper() if cve_raw else None
    target = advisory_payload.get("target") or {}
    telemetry = advisory_payload.get("ai_telemetry") or {}
    vex = advisory_payload.get("vex") or {}
    triage = advisory_payload.get("triage") or {}

    purl = _require_text(target.get("purl"), "target.purl")
    cpe = _require_text(target.get("cpe"), "target.cpe")
    ast_hash = _require_text(telemetry.get("sarif_ast_hash"), "ai_telemetry.sarif_ast_hash")
    vex_status = normalize_vex_status(vex.get("status"))
    poc_verified = bool(telemetry.get("poc_sandbox_verified"))
    ai_confidence = telemetry.get("confidence_score")
    if not isinstance(ai_confidence, (int, float)) or isinstance(ai_confidence, bool):
        raise ValueError("ai_telemetry.confidence_score must be a number in [0, 1]")
    ai_confidence = min(1.0, max(0.0, float(ai_confidence)))
    ssvc_decision = normalize_ssvc_decision(triage.get("ssvc_decision", "Track"))

    # 1. Gate confidence scoring based on VEX status and sandbox PoC verification.
    #    A not_affected (non-reachable) flaw is suppressed to confidence 0
    #    regardless of SSVC escalation; SSVC Act alone never raises it.
    if vex_status == "not_affected":
        stix_confidence = 0
    elif vex_status == "affected" and poc_verified:
        stix_confidence = int(ai_confidence * 100)
    else:
        stix_confidence = 35  # 'under_investigation' or unverified PoC

    # 2. Construct External References (handling both Pre-CVE and Post-CVE states)
    ext_refs = [
        stix2.ExternalReference(
            source_name="cisa-gold-eagle",
            external_id=ge_id,
            url=f"https://kb.cert.org/vince/comm/{ge_id.lower()}",
        )
    ]
    if cve_id:
        ext_refs.append(
            stix2.ExternalReference(
                source_name="cve",
                external_id=cve_id,
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            )
        )

    # 3. Generate deterministic STIX Vulnerability SDO
    vuln_id = generate_deterministic_vuln_id(purl, ast_hash)
    primary_name = cve_id if cve_id else f"{ge_id} (Pre-CVE)"

    vuln_sdo = stix2.Vulnerability(
        id=vuln_id,
        name=primary_name,
        description=advisory_payload.get("summary", "GOLD EAGLE AI-validated defect."),
        confidence=stix_confidence,
        external_references=ext_refs,
        extensions={
            GOLD_EAGLE_EXT_ID: {
                "extension_type": "property-extension",
                "ai_discovery_confidence": ai_confidence,
                "poc_sandbox_verified": poc_verified,
                "sarif_ast_hash": ast_hash,
                "vex_status": vex_status,
                "vex_justification": vex.get("justification"),
                "ssvc_decision": ssvc_decision,
            }
        },
        allow_custom=True,
    )

    # 4. Generate Software SCO
    software_uuid = uuid.uuid5(WEST_VULN_NAMESPACE, purl.lower())
    software_sco = stix2.Software(
        id=f"software--{software_uuid}",
        name=_require_text(target.get("name"), "target.name"),
        version=_require_text(target.get("version"), "target.version"),
        cpe=cpe,
        x_purl=purl,
        allow_custom=True,
    )

    # 5. Link via Relationship SRO
    rel_uuid = uuid.uuid5(WEST_VULN_NAMESPACE, f"{vuln_id}::affects::{software_sco.id}")
    rel_sro = stix2.Relationship(
        id=f"relationship--{rel_uuid}",
        relationship_type="affects",
        source_ref=vuln_sdo.id,
        target_ref=software_sco.id,
        start_time=datetime.now(timezone.utc),
    )

    return stix2.Bundle(objects=[vuln_sdo, software_sco, rel_sro], allow_custom=True)
