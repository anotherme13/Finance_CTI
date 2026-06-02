#!/usr/bin/env python3
import json
import re
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
CASIE_ANN = ROOT / "CASIE" / "data" / "annotation"
CASIE_SRC = ROOT / "CASIE" / "data" / "source"
UMBC_JSON = ROOT / "CyEnts-Cyber-Blog-Dataset" / "cyberJson"
MITRE_BUNDLE = ROOT / "mitre-attack" / "enterprise-attack.json"
OUT_DIR = ROOT / "CTI_extract"

# The 7 CTI features (this is all that finance.json keeps per sample).
FEATURES = (
    "actor",
    "event_type",
    "affected_asset",
    "technical_indicator",
    "consequence",
    "threat_group",
    "reporting_entity",
)

# Acceptance policy for incident-style sources (CASIE, UMBC):
# at least 4/7 features, with technical_indicator + affected_asset + event_type mandatory.
MIN_COVERAGE = 4
MANDATORY_FIELDS = ("technical_indicator", "affected_asset", "event_type")

# MITRE ATT&CK is actor/TTP knowledge, not incidents: it has no monetary
# consequence and rarely a per-incident asset. So it gets its own rule —
# mandatory on the fields MITRE is authoritative for.
MITRE_MIN_COVERAGE = 4
MITRE_MANDATORY_FIELDS = ("threat_group", "technical_indicator")
MITRE_MAX_TECHNIQUES = 6  # cap technique IDs kept in technical_indicator

FINANCE_KEYWORDS = {
    "bank",
    "banking",
    "financial",
    "finance",
    "swift",
    "atm",
    "payment",
    "payments",
    "core banking",
    "credit card",
    "debit card",
    "cardholder",
    "interbank",
    "wire transfer",
    "fintech",
    "insurer",
    "insurance",
    "brokerage",
    "trading",
    "exchange",
    "fraud",
    "money laundering",
    "loan",
    "mortgage",
    "treasury",
}

FINANCE_THREAT_GROUPS = [
    "FIN7",
    "Lazarus Group",
    "Carbanak",
    "TA505",
]

THREAT_GROUP_PATTERNS = [
    r"\bFIN\d+\b",
    r"\bLazarus Group\b",
    r"\bCarbanak\b",
    r"\bTA\d{3,4}\b",
    r"\bAPT\d+\b",
    r"\bUNC\d+\b",
]

EVENT_HINTS = [
    ("ransomware", "deployed"),
    ("phishing", "phishing"),
    ("exploited", "exploited"),
    ("exploit", "exploited"),
    ("breach", "breached"),
    ("disclose", "disclosed"),
    ("patch", "patched"),
    ("backdoor", "deployed"),
    ("trojan", "deployed"),
]

TECH_PATTERNS = [
    r"\bCVE-\d{4}-\d{4,7}\b",
    r"\bT\d{4}(?:\.\d{3})?\b",
    r"\bzero-day\b",
    r"\bSQL injection\b",
    r"\bRCE\b",
    r"\bJNDI\b",
    r"\bwebshell\b",
    r"\bMimikatz\b",
    r"\bPowerShell\b",
    r"\bphishing\b",
    r"\bransomware\b",
    r"\bbackdoor\b",
    r"\btrojan\b",
]

FINANCE_ASSET_PATTERNS = [
    r"\b(SWIFT(?: interbank)? network)\b",
    r"\b(core banking(?: system| platform)?)\b",
    r"\b(payment gateway(?:s)?)\b",
    r"\b(online banking(?: portal)?)\b",
    r"\b(ATM(?: network|s)?)\b",
    r"\b(financial institution(?:s)?)\b",
    r"\b(banks?)\b",
    r"\b(credit card(?: data)?)\b",
    r"\b(debit card(?: data)?)\b",
]

MONEY_PATTERNS = [
    r"(?:\$|USD\s?)\s?\d+[\d,]*(?:\.\d+)?\s?(?:[mbkMBK]|million|billion|thousand)?",
    r"\b\d+[\d,]*(?:\.\d+)?\s?(?:million|billion|thousand)\s?(?:USD|dollars?)\b",
]


def clean_text(s):
    if s is None:
        return None
    s = re.sub(r"\s+", " ", str(s)).strip()
    return s if s else None


def first_match(patterns, text, flags=re.IGNORECASE):
    for pat in patterns:
        m = re.search(pat, text, flags)
        if m:
            if m.groups():
                return clean_text(m.group(1))
            return clean_text(m.group(0))
    return None


def collect_matches(patterns, text, limit=3, flags=re.IGNORECASE):
    found = []
    for pat in patterns:
        for m in re.finditer(pat, text, flags):
            v = clean_text(m.group(0))
            if v and v not in found:
                found.append(v)
            if len(found) >= limit:
                return found
    return found


def detect_reporting_entity(url_or_source):
    if not url_or_source:
        return None
    val = clean_text(url_or_source)
    if not val:
        return None
    if "://" in val:
        host = urlparse(val).netloc.lower().strip()
        if host.startswith("www."):
            host = host[4:]
        return host or None
    return val.lower()


def detect_event_type(text):
    low = text.lower()
    for needle, event in EVENT_HINTS:
        if needle in low:
            return event
    return None


def detect_technical_indicator(text):
    vals = collect_matches(TECH_PATTERNS, text, limit=4)
    return "; ".join(vals) if vals else None


def detect_monetary_consequence(text):
    for pat in MONEY_PATTERNS:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            return clean_text(m.group(0))
    return None


def detect_threat_group(text):
    vals = collect_matches(THREAT_GROUP_PATTERNS, text, limit=2)
    if vals:
        return "; ".join(vals)
    return None


def find_finance_asset(text):
    return first_match(FINANCE_ASSET_PATTERNS, text)


def is_finance_domain(text):
    low = text.lower()
    for kw in FINANCE_KEYWORDS:
        if kw in low:
            return True
    return False


def coverage_count(rec):
    return sum(1 for f in FEATURES if rec.get(f) is not None)


def mark_acceptance(rec, min_cov=MIN_COVERAGE, mandatory=MANDATORY_FIELDS):
    cov = coverage_count(rec)
    rec["coverage_7"] = cov
    has_mandatory = all(rec.get(f) is not None for f in mandatory)
    rec["has_mandatory"] = has_mandatory
    rec["accepted_sample"] = bool(cov >= min_cov and has_mandatory)
    return rec


def extract_casie_records():
    results = []
    ann_files = sorted(CASIE_ANN.glob("*.json"))

    for ann in ann_files:
        try:
            data = json.loads(ann.read_text(encoding="utf-8"))
        except Exception:
            continue

        sourcefile = data.get("sourcefile")
        src_text = None
        if sourcefile:
            src_path = CASIE_SRC / sourcefile
            if src_path.exists():
                src_text = src_path.read_text(encoding="utf-8", errors="ignore")
        if not src_text:
            src_text = data.get("content") or ""

        info = data.get("info") or {}
        title = clean_text(info.get("title"))
        link = info.get("link")
        date = clean_text(info.get("date"))
        reporter = detect_reporting_entity(link)
        threat_group = detect_threat_group(src_text)
        consequence = detect_monetary_consequence(src_text)

        cyberevent = data.get("cyberevent") or {}
        hoppers = cyberevent.get("hopper") or []
        for hop in hoppers:
            for ev in hop.get("events", []):
                event_type = clean_text(ev.get("subtype")) or clean_text(ev.get("type"))
                nugget_text = clean_text((ev.get("nugget") or {}).get("text"))

                actor = None
                victim = None
                tech = None
                for arg in ev.get("argument", []) or []:
                    arg_text = clean_text(arg.get("text"))
                    role = (arg.get("role") or {}).get("type")
                    role = clean_text(role)

                    if role and role.lower() in {"attacker", "threat-actor"} and not actor:
                        actor = arg_text
                    if role and role.lower() in {"victim", "target", "affected-entity"} and not victim:
                        victim = arg_text
                    if role and role.lower() in {"vulnerability", "attack-pattern", "capabilities"} and not tech:
                        tech = arg_text

                affected_asset = victim
                if affected_asset and not is_finance_domain(affected_asset):
                    fallback_asset = find_finance_asset(src_text)
                    affected_asset = fallback_asset
                if not affected_asset:
                    affected_asset = find_finance_asset(src_text)

                if not event_type:
                    event_type = detect_event_type(src_text)
                if not tech:
                    tech = detect_technical_indicator(src_text)

                full_text = " ".join([v for v in [title, nugget_text, src_text] if v])
                finance_hit = is_finance_domain(full_text) or (affected_asset is not None)
                if not finance_hit:
                    continue

                rec = {
                    "dataset": "CASIE",
                    "record_id": f"CASIE::{ann.stem}::{ev.get('index', 'event')}",
                    "source_file": sourcefile,
                    "title": title,
                    "date": date,
                    "source_link": link,
                    "actor": actor,
                    "event_type": clean_text(event_type),
                    "affected_asset": clean_text(affected_asset),
                    "technical_indicator": clean_text(tech),
                    "consequence": clean_text(consequence),
                    "threat_group": clean_text(threat_group),
                    "reporting_entity": clean_text(reporter),
                }
                results.append(mark_acceptance(rec))

    return results


def iter_jsonl(path):
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except Exception:
                continue


def extract_umbc_records():
    results = []
    jsonl_files = sorted(UMBC_JSON.glob("*.jsonl"))

    for p in jsonl_files:
        for row in iter_jsonl(p):
            if not isinstance(row, dict) or not row:
                continue

            url = next(iter(row.keys()))
            payload = row.get(url) or {}
            text = clean_text(payload.get("text"))
            if not text:
                continue

            if not is_finance_domain(text):
                continue

            meta = payload.get("metadata") or {}
            reporting_entity = detect_reporting_entity(meta.get("source") or url)
            date = clean_text(meta.get("dateCreated"))

            threat_group = detect_threat_group(text)
            event_type = detect_event_type(text)
            affected_asset = find_finance_asset(text)
            technical_indicator = detect_technical_indicator(text)
            consequence = detect_monetary_consequence(text)

            actor = None
            if threat_group:
                actor = threat_group.split(";")[0].strip()

            rec = {
                "dataset": "UMBC-CyEnts",
                "record_id": f"UMBC::{p.stem}::{abs(hash(url))}",
                "source_file": str(p.relative_to(ROOT)),
                "title": clean_text(urlparse(url).path.strip("/").split("/")[-1]),
                "date": date,
                "source_link": url,
                "actor": clean_text(actor),
                "event_type": clean_text(event_type),
                "affected_asset": clean_text(affected_asset),
                "technical_indicator": clean_text(technical_indicator),
                "consequence": clean_text(consequence),
                "threat_group": clean_text(threat_group),
                "reporting_entity": clean_text(reporting_entity),
            }
            results.append(mark_acceptance(rec))

    return results


def mitre_technique_id(attack_pattern):
    for ref in attack_pattern.get("external_references", []) or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def extract_mitre_records():
    """Actor/TTP track: finance threat groups + campaigns from ATT&CK STIX.

    Strong fields: actor, threat_group, technical_indicator (technique IDs).
    Weak/absent: affected_asset, consequence (ATT&CK is not incident-level).
    """
    results = []
    if not MITRE_BUNDLE.exists():
        return results

    bundle = json.loads(MITRE_BUNDLE.read_text(encoding="utf-8"))
    objs = bundle.get("objects", [])

    # attack-pattern STIX id -> Txxxx technique id
    technique_by_id = {}
    for o in objs:
        if o.get("type") == "attack-pattern":
            tid = mitre_technique_id(o)
            if tid:
                technique_by_id[o["id"]] = tid

    # source object (group/campaign) -> ordered list of technique ids it uses
    techniques_by_source = {}
    for o in objs:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses":
            continue
        tid = technique_by_id.get(o.get("target_ref"))
        if not tid:
            continue
        techniques_by_source.setdefault(o["source_ref"], [])
        if tid not in techniques_by_source[o["source_ref"]]:
            techniques_by_source[o["source_ref"]].append(tid)

    for o in objs:
        if o.get("type") not in ("intrusion-set", "campaign"):
            continue
        name = clean_text(o.get("name"))
        desc = o.get("description") or ""
        if not is_finance_domain(name + " " + desc):
            continue

        tids = techniques_by_source.get(o["id"], [])[:MITRE_MAX_TECHNIQUES]
        technical_indicator = "; ".join(tids) if tids else None

        # An intrusion-set IS a threat group; for campaigns fall back to text.
        if o.get("type") == "intrusion-set":
            threat_group = name
        else:
            threat_group = detect_threat_group(name + " " + desc)

        link = None
        for ref in o.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("url"):
                link = ref["url"]
                break

        rec = {
            "dataset": "MITRE-ATTACK",
            "record_id": f"MITRE::{o.get('type')}::{o['id'].split('--')[-1]}",
            "source_file": str(MITRE_BUNDLE.relative_to(ROOT)),
            "title": name,
            "date": clean_text(o.get("modified")),
            "source_link": link,
            "actor": name,
            "event_type": detect_event_type(desc),
            "affected_asset": find_finance_asset(desc),
            "technical_indicator": technical_indicator,
            "consequence": detect_monetary_consequence(desc),
            "threat_group": clean_text(threat_group),
            "reporting_entity": "MITRE",
        }
        results.append(
            mark_acceptance(rec, MITRE_MIN_COVERAGE, MITRE_MANDATORY_FIELDS)
        )

    return results


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=True) + "\n")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    casie = extract_casie_records()
    umbc = extract_umbc_records()
    mitre = extract_mitre_records()

    all_rows = casie + umbc + mitre
    accepted = [r for r in all_rows if r.get("accepted_sample")]

    # Coverage distribution over all finance records (for the summary).
    cov_dist = {}
    for r in all_rows:
        c = r.get("coverage_7", 0)
        cov_dist[c] = cov_dist.get(c, 0) + 1

    # finance.json: only the 7 CTI features per accepted sample, nothing else.
    feature_only = [{f: r.get(f) for f in FEATURES} for r in accepted]
    (OUT_DIR / "finance.json").write_text(
        json.dumps(feature_only, indent=2, ensure_ascii=True), encoding="utf-8"
    )

    # summary.txt: quick human-readable overview.
    casie_acc = sum(1 for r in accepted if r["dataset"] == "CASIE")
    umbc_acc = sum(1 for r in accepted if r["dataset"] == "UMBC-CyEnts")
    mitre_acc = sum(1 for r in accepted if r["dataset"] == "MITRE-ATTACK")
    nonnull = {f: sum(1 for r in accepted if r.get(f) is not None) for f in FEATURES}
    n = len(accepted) or 1

    lines = [
        "Finance CTI extraction summary",
        "=" * 40,
        "Sources     : CASIE + UMBC-CyEnts (incident) + MITRE ATT&CK (actor/TTP)",
        f"Accept rule (CASIE/UMBC) : coverage >= {MIN_COVERAGE} AND mandatory {list(MANDATORY_FIELDS)}",
        f"Accept rule (MITRE)      : coverage >= {MITRE_MIN_COVERAGE} AND mandatory {list(MITRE_MANDATORY_FIELDS)}",
        "",
        f"Total finance records (pre-accept) : {len(all_rows)}",
        f"Accepted samples                   : {len(accepted)}",
        f"  from CASIE                       : {casie_acc}",
        f"  from UMBC-CyEnts                 : {umbc_acc}",
        f"  from MITRE-ATTACK                : {mitre_acc}",
        "",
        "Coverage distribution (all finance records):",
    ]
    for k in sorted(cov_dist, reverse=True):
        lines.append(f"  coverage {k} : {cov_dist[k]}")
    lines.append("")
    lines.append("Feature fill rate (within accepted):")
    for f in FEATURES:
        lines.append(f"  {f:20} {nonnull[f]:5}/{len(accepted)}  ({100 * nonnull[f] // n}%)")
    summary_txt = "\n".join(lines) + "\n"

    (OUT_DIR / "summary.txt").write_text(summary_txt, encoding="utf-8")

    print(summary_txt)


if __name__ == "__main__":
    main()
