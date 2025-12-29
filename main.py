import argparse
import json
import os
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import yaml
from jinja2 import Environment, BaseLoader


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def utc_now() -> str:
    """Return current UTC time in ISO 8601 with Z suffix."""
    return datetime.now(tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class Indicator:
    type: str
    value: str
    risk: Dict[str, Any] = field(default_factory=dict)
    allowlisted: bool = False


@dataclass
class Asset:
    device_id: Optional[str] = None
    hostname: Optional[str] = None
    ip: Optional[str] = None


@dataclass
class Triage:
    severity: int
    bucket: str
    tags: List[str]
    suppressed: bool


@dataclass
class MitreInfo:
    techniques: List[str]


@dataclass
class Action:
    type: str
    target: str
    result: str
    ts: str


@dataclass
class TimelineEntry:
    stage: str
    ts: str
    details: str


@dataclass
class Incident:
    incident_id: str
    source_alert: Dict[str, Any]
    asset: Asset
    indicators: List[Indicator]
    triage: Optional[Triage] = None
    mitre: Optional[MitreInfo] = None
    actions: List[Action] = field(default_factory=list)
    timeline: List[TimelineEntry] = field(default_factory=list)


def load_yaml(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_alert(raw_alert: Dict[str, Any]) -> Incident:
    incident_id = f"inc-{raw_alert.get('alert_id') or uuid.uuid4().hex}"

    asset_raw = raw_alert.get("asset", {}) or {}
    asset = Asset(
        device_id=asset_raw.get("device_id"),
        hostname=asset_raw.get("hostname"),
        ip=asset_raw.get("ip"),
    )

    indicators: List[Indicator] = []
    raw_iocs = raw_alert.get("indicators", {}) or {}

    for ioc_type in ("ipv4", "domains", "urls", "sha256"):
        for value in raw_iocs.get(ioc_type, []) or []:
            indicators.append(Indicator(type=ioc_type, value=value))

    incident = Incident(
        incident_id=incident_id,
        source_alert=raw_alert,
        asset=asset,
        indicators=indicators,
    )
    incident.timeline.append(
        TimelineEntry(stage="ingest", ts=utc_now(), details="Alert ingested and normalized")
    )
    return incident


def _resolve_connectors_base_dir(connectors_cfg: Dict[str, Any]) -> Dict[str, str]:
    """
    Return mapping provider -> base_dir (absolute path on disk).
    Handles file:// scheme and the mocks/ti vs mocks/it typo in the sample challenge.
    """
    providers_cfg = connectors_cfg.get("providers", {}) or {}
    base_map: Dict[str, str] = {}

    for name, cfg in providers_cfg.items():
        base_url = cfg.get("base_url")
        if not base_url:
            continue
        if base_url.startswith("file://"):
            rel_path = base_url[len("file://") :].lstrip("/\\")
        else:
            rel_path = base_url

        candidate = os.path.join(BASE_DIR, rel_path)
        if not os.path.exists(candidate) and "mocks/ti" in rel_path:
            # Handle provided folder name mocks/it
            alt_rel = rel_path.replace("mocks/ti", "mocks/it")
            alt_candidate = os.path.join(BASE_DIR, alt_rel)
            if os.path.exists(alt_candidate):
                candidate = alt_candidate

        base_map[name] = candidate
    return base_map


def _ioc_filename(provider: str, indicator: Indicator) -> str:
    # Map indicator type to key used in filenames
    key = indicator.type
    # The sample mocks use singular "domain" in filenames, while the normalized
    # type is "domains". Adjust here so we can resolve the correct JSON file.
    if key == "domains":
        key = "domain"
    return f"{provider}_{key}_{indicator.value}.json"


def _map_provider_result(provider: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    verdict = "unknown"
    score = 0

    if provider == "anomali":
        verdict = raw.get("risk", "unknown")
        score = int(raw.get("confidence", 0))
    elif provider == "defender_ti":
        rep = str(raw.get("reputation", "unknown")).lower()
        if rep in ("malicious", "suspicious", "clean", "unknown"):
            verdict = rep
        score = int(raw.get("score", 0))
    elif provider == "reversinglabs":
        cls = str(raw.get("classification", "unknown")).lower()
        if cls in ("malicious", "suspicious", "clean", "unknown"):
            verdict = cls
        score = int(raw.get("score", 0))

    return {"provider": provider, "verdict": verdict, "score": score}


def enrich_indicators(incident: Incident, connectors_cfg: Dict[str, Any]) -> None:
    base_dirs = _resolve_connectors_base_dir(connectors_cfg)

    # Simple mapping of indicator type to likely providers, based on sample mocks
    provider_order = {
        "ipv4": ["anomali"],
        "domains": ["defender_ti"],
        "urls": ["defender_ti"],
        "sha256": ["reversinglabs"],
    }

    for ind in incident.indicators:
        results: List[Dict[str, Any]] = []
        for provider in provider_order.get(ind.type, []):
            base_dir = base_dirs.get(provider)
            if not base_dir:
                continue
            filename = _ioc_filename(provider, ind)
            path = os.path.join(base_dir, filename)
            if not os.path.exists(path):
                continue
            raw_result = load_json(path)
            mapped = _map_provider_result(provider, raw_result)
            results.append(mapped)

        if not results:
            ind.risk = {"verdict": "unknown", "score": 0, "sources": []}
            continue

        # Merge results: worst verdict + max score
        verdict_order = {"malicious": 3, "suspicious": 2, "clean": 1, "unknown": 0}
        best_verdict = "unknown"
        best_score = 0
        sources: List[str] = []

        for r in results:
            sources.append(r["provider"])
            if r["score"] > best_score:
                best_score = r["score"]
            if verdict_order.get(r["verdict"], 0) > verdict_order.get(best_verdict, 0):
                best_verdict = r["verdict"]

        ind.risk = {
            "verdict": best_verdict,
            "score": best_score,
            "sources": sources,
        }

    incident.timeline.append(
        TimelineEntry(stage="enrich", ts=utc_now(), details="Indicators enriched with local TI")
    )


def apply_allowlists(incident: Incident, allowlists_cfg: Dict[str, Any]) -> Dict[str, Any]:
    indicators_cfg = (allowlists_cfg.get("indicators") or {})
    assets_cfg = (allowlists_cfg.get("assets") or {})

    # Mark allowlisted indicators
    for ind in incident.indicators:
        allowed_values = indicators_cfg.get(ind.type, []) or []
        if ind.value in allowed_values:
            ind.allowlisted = True

    # Asset allowlist (for response)
    allowed_devices = assets_cfg.get("device_ids", []) or []
    asset_allowlisted = (
        incident.asset.device_id is not None and incident.asset.device_id in allowed_devices
    )
    return {"asset_allowlisted": asset_allowlisted}


def triage_incident(incident: Incident, allowlists_cfg: Dict[str, Any], mitre_cfg: Dict[str, Any]) -> None:
    allowlist_info = apply_allowlists(incident, allowlists_cfg)

    alert_type = incident.source_alert.get("type", "Unknown")
    base_severity_map = {
        "Malware": 70,
        "Phishing": 60,
        "Beaconing": 65,
        "CredentialAccess": 75,
        "C2": 80,
    }
    severity = base_severity_map.get(alert_type, 40)

    # Intel boosts
    verdicts = [ind.risk.get("verdict") for ind in incident.indicators]
    flagged = [v for v in verdicts if v in ("malicious", "suspicious")]

    if any(v == "malicious" for v in verdicts):
        severity += 20
    elif any(v == "suspicious" for v in verdicts):
        severity += 10

    if len(flagged) > 1:
        extra = min((len(flagged) - 1) * 5, 20)
        severity += extra

    tags: List[str] = []

    # Allowlist suppression (per IOC)
    for ind in incident.indicators:
        if ind.allowlisted:
            severity -= 25
            if "allowlisted" not in tags:
                tags.append("allowlisted")

    # All IOCs allowlisted?
    all_allowlisted = bool(incident.indicators) and all(ind.allowlisted for ind in incident.indicators)

    suppressed = False
    if all_allowlisted:
        severity = 0
        suppressed = True
        if "suppressed" not in tags:
            tags.append("suppressed")

    # Clamp
    severity = max(0, min(100, severity))

    # Bucket
    if severity == 0:
        bucket = "Suppressed"
    elif 1 <= severity <= 39:
        bucket = "Low"
    elif 40 <= severity <= 69:
        bucket = "Medium"
    elif 70 <= severity <= 89:
        bucket = "High"
    else:
        bucket = "Critical"

    triage = Triage(severity=severity, bucket=bucket, tags=tags, suppressed=suppressed)
    incident.triage = triage

    # MITRE tagging
    mitre_types = mitre_cfg.get("types", {}) or {}
    defaults = mitre_cfg.get("defaults", []) or []
    techniques = mitre_types.get(alert_type, defaults)
    incident.mitre = MitreInfo(techniques=list(techniques))

    incident.timeline.append(
        TimelineEntry(
            stage="triage",
            ts=utc_now(),
            details=f"Triage completed: severity={severity}, bucket={bucket}",
        )
    )

    # Store allowlist info for responder
    incident._asset_allowlisted = allowlist_info["asset_allowlisted"]  # type: ignore[attr-defined]


def maybe_respond_isolation(incident: Incident, out_dir: str) -> None:
    triage = incident.triage
    if triage is None:
        return

    device_id = incident.asset.device_id
    suppressed = triage.suppressed
    asset_allowlisted = getattr(incident, "_asset_allowlisted", False)  # type: ignore[attr-defined]

    if (
        suppressed
        or triage.severity < 70
        or not device_id
        or asset_allowlisted
    ):
        return

    ts = utc_now()
    line = (
        f"{ts} isolate device_id={device_id} incident={incident.incident_id} result=isolated\n"
    )
    log_path = os.path.join(out_dir, "isolation.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line)

    incident.actions.append(
        Action(type="isolate", target=f"device:{device_id}", result="isolated", ts=ts)
    )
    incident.timeline.append(
        TimelineEntry(stage="respond", ts=ts, details="Simulated device isolation")
    )


SUMMARY_TEMPLATE = """
# Incident {{ incident.incident_id }}

**Severity:** {{ incident.triage.severity }} ({{ incident.triage.bucket }})  
**Suppressed:** {{ incident.triage.suppressed }}  
**Tags:** {% if incident.triage.tags %}{{ incident.triage.tags | join(", ") }}{% else %}-{% endif %}

## Asset

- **Device ID:** {{ incident.asset.device_id or "-" }}
- **Hostname:** {{ incident.asset.hostname or "-" }}
- **IP:** {{ incident.asset.ip or "-" }}

## Indicators

| Type | Value | Verdict | Score | Allowlisted | Sources |
|------|-------|---------|-------|-------------|---------|
{% for ind in incident.indicators -%}
| {{ ind.type }} | {{ ind.value }} | {{ ind.risk.verdict }} | {{ ind.risk.score }} | {{ ind.allowlisted }} | {{ ind.risk.sources | join(", ") }} |
{% endfor %}

## MITRE ATT&CK

Techniques: {% if incident.mitre.techniques %}{{ incident.mitre.techniques | join(", ") }}{% else %}-{% endif %}

## Actions

{% if incident.actions %}
| Type | Target | Result | Timestamp |
|------|--------|--------|-----------|
{% for a in incident.actions -%}
| {{ a.type }} | {{ a.target }} | {{ a.result }} | {{ a.ts }} |
{% endfor %}
{% else %}
No response actions were taken.
{% endif %}

## Timeline

{% for ev in incident.timeline -%}
- **{{ ev.ts }}** ({{ ev.stage }}): {{ ev.details }}
{% endfor %}
"""


def render_summary_markdown(incident: Incident) -> str:
    env = Environment(loader=BaseLoader(), autoescape=False)
    tmpl = env.from_string(SUMMARY_TEMPLATE)

    # Convert dataclasses to naive dicts to simplify template usage
    def convert(obj: Any) -> Any:
        if isinstance(obj, list):
            return [convert(x) for x in obj]
        if hasattr(obj, "__dataclass_fields__"):
            return {k: convert(v) for k, v in asdict(obj).items()}
        return obj

    data = convert(incident)
    return tmpl.render(incident=data)


def incident_to_json_dict(incident: Incident) -> Dict[str, Any]:
    return {
        "incident_id": incident.incident_id,
        "source_alert": incident.source_alert,
        "asset": asdict(incident.asset),
        "indicators": [asdict(i) for i in incident.indicators],
        "triage": asdict(incident.triage) if incident.triage else None,
        "mitre": asdict(incident.mitre) if incident.mitre else None,
        "actions": [asdict(a) for a in incident.actions],
        "timeline": [asdict(t) for t in incident.timeline],
    }


def run_pipeline(alert_path: str) -> Incident:
    alert_abs = (
        alert_path
        if os.path.isabs(alert_path)
        else os.path.join(BASE_DIR, alert_path)
    )
    raw_alert = load_json(alert_abs)

    connectors_cfg = load_yaml(os.path.join(BASE_DIR, "configs", "connectors.yml"))
    mitre_cfg = load_yaml(os.path.join(BASE_DIR, "configs", "mitre_map.yml"))
    allowlists_cfg = load_yaml(os.path.join(BASE_DIR, "configs", "allowlists.yml"))

    incident = normalize_alert(raw_alert)
    enrich_indicators(incident, connectors_cfg)
    triage_incident(incident, allowlists_cfg, mitre_cfg)

    out_dir = os.path.join(BASE_DIR, "out")
    maybe_respond_isolation(incident, out_dir)

    # Persist incident JSON
    incidents_dir = os.path.join(out_dir, "incidents")
    os.makedirs(incidents_dir, exist_ok=True)
    incident_path = os.path.join(incidents_dir, f"{incident.incident_id}.json")
    with open(incident_path, "w", encoding="utf-8") as f:
        json.dump(incident_to_json_dict(incident), f, indent=2)

    # Persist analyst summary
    summaries_dir = os.path.join(out_dir, "summaries")
    os.makedirs(summaries_dir, exist_ok=True)
    summary_path = os.path.join(summaries_dir, f"{incident.incident_id}.md")
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(render_summary_markdown(incident))

    return incident


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini SOAR pipeline async challenge")
    parser.add_argument("alert_path", help="Path to alert JSON file, e.g. alerts/sentinel.json")
    args = parser.parse_args()

    incident = run_pipeline(args.alert_path)
    print(json.dumps(incident_to_json_dict(incident), indent=2))


if __name__ == "__main__":
    main()


