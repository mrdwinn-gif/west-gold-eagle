# west-gold-eagle — PUBLIC

**WEST-DOSSIER-2026-1109 — GOLD EAGLE Federal Cyber Defense Clearinghouse &
STIX 2.1 / VEX Telemetry Automation Architecture**
Western Intelligence LLC (WEST), Director Daniel Patrick Winn — November 9, 2026.

> PUBLIC — open code. WEST's GOLD EAGLE design, not a federal specification.

## What this is

GOLD EAGLE is described in the dossier as the federal clearinghouse for
AI-discovered software vulnerabilities (established July 14, 2026, under
Executive Order 14409; co-chaired by the U.S. Department of the Treasury,
CISA, and the Department of War; operating on Carnegie Mellon University's
VINCE infrastructure). Because frontier AI models discover code defects
faster than MITRE/NVD can mint CVE identifiers, WEST's ingestion
architecture shifts defensive work from discovery to high-speed
deduplication, reachability validation, and automated exposure mapping.

Source document: `docs/WEST-DOSSIER-2026-1109__GOLD_EAGLE_Cyber_Defense___STIX_2.1_VEX_Telemetry_Architecture_0_gt9m.odt`
(3.0 MB — most of that is fonts embedded in the ODT). A full text export
is in `docs/WEST-DOSSIER-2026-1109.md`.

## The four-stage pipeline

1. **Deterministic Identity Resolution (Pre-CVE → Post-CVE).** Incoming
   GOLD EAGLE disclosures (`GE-2026-XXXXX`) are keyed in Redis and STIX 2.1
   using a deterministic UUIDv5 derived from the target component's Package
   URL (PURL) and the root-cause SARIF AST hash — not mutable tracking
   strings. When NVD assigns an official CVE weeks later, Neo4j `MERGE`
   logic re-keys the master node in place, preserving historical edges,
   indicator relationships, and audit trails without duplicate graph
   entities.
2. **VEX & SSVC Pre-Execution Gating.** Raw feeds are filtered through
   CSAF/OpenVEX exploitability states (`affected`, `not_affected`,
   `under_investigation`) and CISA SSVC decisions (`Track`, `Attend`,
   `Act`) embedded in a custom STIX 2.1 property extension
   (`x-gold-eagle-vex-ext`). Non-reachable flaws (`not_affected`) are
   logged to immutable storage and suppressed from analyst queues.
3. **Autonomous External Surface Recon (Shodan + PostGIS).** When a
   sandbox-verified flaw enters OpenCTI with `vex_status == "affected"`
   and `ssvc_decision == "Act"`, an async Python enrichment worker extracts
   the target CPE, queries Shodan for exposed internet-facing instances,
   and cross-references host IPs against PostGIS critical-infrastructure
   boundary polygons (5 km proximity radius).
4. **Closed-Loop STIX 2.1 Indicator Injection.** Verified external
   exposures near critical sectors are written back into OpenCTI as
   high-confidence STIX 2.1 Indicator objects
   (`[ipv4-addr:value = 'X.X.X.X' AND network-traffic:dst_port = YYYY]`)
   linked via an `indicates` relationship to the parent vulnerability node.

Federal routing boundaries in the dossier: GOLD EAGLE for large-scale
AI-discovered disclosures; VINCE for traditional single-instance/human
CVD; JCDC for adversary use of AI; CISA Central for active intrusions.

## Contents

| Path | What it is |
|---|---|
| `src/stix_transformer.py` | Module A — CSAF/VEX + GOLD EAGLE → STIX 2.1 deterministic transformer (`transform_goldeagle_vex_to_stix`, `generate_deterministic_vuln_id`) |
| `src/neo4j_gold_eagle.cypher` | Module B — Neo4j graph orchestration & Pre-CVE → Post-CVE state machine (3 stages: ingest/update, component assignment, Post-CVE transition) |
| `src/opencti_enrichment_worker.py` | Module C — OpenCTI enrichment worker: Shodan exposure lookup + PostGIS spatial correlation, gated on `Act` / `affected` |
| `examples/stix_example_ge-2026-08914.json` | STIX 2.1 bundle example from the dossier (GE-2026-08914, Pre-CVE; heap buffer overflow in an industrial Modbus TCP parser; `libmodbus-rtu-gw` 3.1.8) |
| `docs/WEST-DOSSIER-2026-1109.md` | Full dossier text export |
| `docs/WEST-DOSSIER-2026-1109__GOLD_EAGLE_…_0_gt9m.odt` | Original source dossier (unmodified copy) |
| `tests/test_pipeline.py` | End-to-end test harness — 3 cases: Pre-CVE → CVE UUIDv5 resolution + SSVC `Act` triage, mock Shodan correlation + STIX 2.1 Indicator injection, OpenVEX `not_affected` suppression |
| `docker-compose.yml` | Containerized test harness (`docker compose run --rm test`); no live OpenCTI / Shodan / PostGIS required |
| `requirements.txt` | Python dependencies |

## Configuration — environment variables only, no secrets in this repo

```sh
export SHODAN_API_KEY=<redacted>
export POSTGIS_DSN="…"       # PostgreSQL/PostGIS DSN for Module C
```

Both Python modules read credentials only from environment variables.
No API key, token, password, or other secret is stored anywhere in this
repository (verified by scan: no literal key assignments, no `ghp_` /
`github_pat_` strings). The OpenCTI connector helper in Module C reads
its own configuration from the environment as usual for `pycti`.

## Deployment checklist (from the dossier, §5)

- STIX 2.1 / VEX Transformer: deploy `transform_goldeagle_vex_to_stix()`
  to the primary intake worker.
- Neo4j Graph State Machine: execute the 3-stage Cypher `MERGE`
  constraints on the production graph instance.
- OpenCTI Shodan/PostGIS Worker: configure `SHODAN_API_KEY` and
  `POSTGIS_DSN` in the container stack.
- Federal Clearinghouse Channel: direct large-scale AI vulnerability
  coordination to `clearinghouse@cisa.dhs.gov`.

## Verification notes (extraction Nov 9, 2026; remediation Dec 15, 2026)

- All Python files pass `python3 -m py_compile`. The STIX example
  validates with `python3 -m json.tool`.
- Code was originally extracted from the ODT with indentation preserved
  (the ODT encodes leading spaces as `<text:s>` runs; a flat text
  extraction drops them and would not compile). The Dec 15, 2026
  remediation supersedes the extracted Modules A and C; Module B and
  the dossier documents remain as extracted.
- **Runtime-tested end-to-end (Dec 15, 2026):** all three cases in
  `tests/test_pipeline.py` pass — Pre-CVE → CVE deterministic UUIDv5
  identity resolution with CISA SSVC `Act` triage gating, mock Shodan
  surface correlation + PostGIS enrichment feeding STIX 2.1 Indicator
  injection into a fake OpenCTI helper, and OpenVEX `not_affected`
  suppression (confidence 0, Shodan never queried, nothing written).
  Run them with `python -m pytest tests/test_pipeline.py -v` or
  `docker compose run --rm test`. The harness uses mocks/fakes, so no
  live OpenCTI / Neo4j / Shodan / PostGIS instance was exercised;
  live-integration testing on a sensor/integration instance is still
  recommended before production deployment.
- Module A no longer imports `hashlib` (unused in the source; removed
  Dec 15, 2026). Its UUIDv5 seed canonicalization is unchanged, so
  vulnerability ids minted before the remediation still resolve to the
  same entity; VEX status and SSVC decision are now validated against
  their closed vocabularies and normalized before gating.
- Module C constructs `OpenCTIConnectorHelper()` lazily inside
  `get_helper()` / `main()` (Dec 15, 2026), never at import time, so
  importing the worker requires no live OpenCTI credentials. The host
  connector still supplies the event loop / stream subscription and
  calls `process_incoming_gold_eagle_vulnerability()` per event;
  running the module directly validates the OpenCTI configuration.
- Module B, stage 3, sets the vulnerability status to `"Resolved"` when
  a CVE is assigned (source wording, kept verbatim) — confirm that is
  the intended state name before running it on a production graph.
- The STIX example bundle references the `x-gold-eagle-vex-ext`
  extension-definition ID but does not include an `extension-definition`
  object itself in the bundle (as in the source).
- The dossier's GOLD EAGLE / Executive Order 14409 / VINCE claims are
  reproduced as written; they were **not** independently verified
  against CISA / federal sources before extraction.
