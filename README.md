# Finance CTI Dataset

Real Cyber Threat Intelligence (CTI) for the **CTI Poisoner Agent** capstone.
Goal: build a finance-domain CTI corpus to fine-tune an LLM that generates
convincing fake CTI (honeypot) for defensive use. See `intial_information.txt`
for full project context.

Each CTI sample is described by **7 features**:

| Feature | Meaning | Example |
|---|---|---|
| `actor` | Who performed the action | "Mandiant", "FIN7" |
| `event_type` | Kind of event | "exploited", "deployed", "Databreach" |
| `affected_asset` | System/org affected (finance context) | "SWIFT network", "credit card" |
| `technical_indicator` | CVE / version / technique | "CVE-2024-1234", "JNDI" |
| `consequence` | Real impact, monetary loss for finance | "$81M transferred" |
| `threat_group` | Attributed group | "FIN7", "Lazarus Group" |
| `reporting_entity` | Who reported it | "kaspersky.com", "MITRE" |

Missing features are kept as `null` (no LLM fill — avoids hallucination).

## Two-track design

Sources cover **different aspects** and use **different acceptance rules**:

- **CASIE + UMBC-CyEnts** — incident-style CTI. Strong on `affected_asset`,
  `consequence`, `event_type`.
- **MITRE ATT&CK** (`mitre-attack/`) — actor/TTP knowledge. Strong on `actor`,
  `threat_group`, `technical_indicator` (real `Txxxx` technique IDs pulled from
  `uses` relationships); has **no** monetary `consequence` and rarely a
  per-incident `affected_asset`.

Both tracks emit the same 7-feature shape into the same `finance.json`.

## Folder layout

| Path | What it is |
|---|---|
| `extract_finance_cti.py` | Extractor: scans sources, filters finance, writes the dataset |
| `CASIE/` | CASIE source dataset (1000 articles, event annotations) |
| `CyEnts-Cyber-Blog-Dataset/` | UMBC cyber blog dataset (JSONL articles) |
| `mitre-attack/` | MITRE ATT&CK STIX bundle (`enterprise-attack.json`, release v19.1) |
| `CTI_extract/` | **Output** — see below |
| `intial_information.txt` | Project brief / decisions log |

## Output (`CTI_extract/`)

- `finance.json` — accepted samples, **7 features only** (JSON array).
- `summary.txt` — quick stats: counts, coverage distribution, per-feature fill rate.

## Acceptance rule

A sample is accepted when `coverage >= 4` (≥4 of 7 features non-null) **and** its
track's mandatory fields are present:

- **CASIE / UMBC**: `technical_indicator` + `affected_asset` + `event_type`
- **MITRE**: `threat_group` + `technical_indicator`

Current result: **1239 accepted** out of 4167 finance candidates —
CASIE 1136 + UMBC 48 + MITRE 55.

## Run

```bash
python extract_finance_cti.py
```

Tune the rule via `MIN_COVERAGE` and `MANDATORY_FIELDS` at the top of the script.