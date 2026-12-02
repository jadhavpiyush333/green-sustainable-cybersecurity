"""G-SEC Smart Telemetry and Edge Pre-Processor."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List


SEVERITY_WEIGHTS = {"critical": 0.95, "high": 0.80, "medium": 0.55, "low": 0.25, "info": 0.10}
NOISE_CATEGORIES = {"health_check", "keepalive", "benign_dns", "routine_ntp"}


@dataclass
class PipelineStats:
    total_raw_events: int
    raw_bytes: int
    hot_tier_events: int
    hot_tier_bytes: int
    cold_archive_summaries: int
    cold_archive_bytes: int
    suppressed_rot_events: int
    event_reduction_pct: float
    hot_byte_reduction_pct: float
    estimated_siem_energy_saved_pct: float
    theta_risk: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def normalize_ocsf_trim(event: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a security log and remove empty fields."""
    trimmed = {k: v for k, v in event.items() if v is not None and v != "" and k != "redundant_padding"}
    return {
        "time": trimmed.get("timestamp", datetime.now(timezone.utc).isoformat()),
        "category": trimmed.get("category", "unknown"),
        "severity": str(trimmed.get("severity", "info")).lower(),
        "src_ip": trimmed.get("src_ip", "0.0.0.0"),
        "dst_port": trimmed.get("dst_port", 0),
        "action": trimmed.get("action", "observed"),
        "asset_id": trimmed.get("asset_id", "untagged"),
        "msg": trimmed.get("message", ""),
    }


def score_security_signal(norm_event: Dict[str, Any]) -> float:
    """Compute the security signal score used by the risk gate."""
    sev = norm_event.get("severity", "info")
    base = SEVERITY_WEIGHTS.get(sev, 0.15)
    if norm_event.get("category", "") in NOISE_CATEGORIES:
        base *= 0.25
    if norm_event.get("action") in ("exploit_attempt", "lateral_movement", "privilege_escalation", "malware_exec"):
        base = max(base, 0.88)
    elif norm_event.get("action") == "port_scan_drop":
        base = max(base, 0.45)
    return round(min(max(base, 0.0), 1.0), 3)


class EdgeTelemetryPreprocessor:
    """Route telemetry between hot SIEM storage and cold archive."""

    def __init__(self, theta_risk: float = 0.40, cold_ttl_days: int = 90) -> None:
        if not 0.0 <= theta_risk <= 1.0:
            raise ValueError("theta_risk must be in [0.0, 1.0].")
        self.theta_risk = theta_risk
        self.cold_ttl_days = cold_ttl_days

    def process_batch(self, raw_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Process telemetry events and return routing metrics."""
        if not raw_events:
            empty_stats = PipelineStats(0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, 0.0, self.theta_risk)
            return {"stats": empty_stats.to_dict(), "hot_events": [], "cold_summaries": []}

        raw_bytes = sum(len(json.dumps(ev, separators=(",", ":")).encode("utf-8")) for ev in raw_events)
        hot_events: List[Dict[str, Any]] = []
        cold_buckets: Dict[str, Dict[str, Any]] = {}
        scan_buckets: Dict[str, Dict[str, Any]] = {}
        suppressed_rot = 0

        for ev in raw_events:
            norm = normalize_ocsf_trim(ev)
            sig = score_security_signal(norm)
            norm["signal_score"] = sig

            if sig < self.theta_risk:
                suppressed_rot += 1
                key_src = f"{norm['category']}|{norm['severity']}|{norm['action']}"
                digest = hashlib.blake2b(key_src.encode("utf-8"), digest_size=6).hexdigest()
                if digest not in cold_buckets:
                    cold_buckets[digest] = {
                        "summary_id": digest,
                        "category": norm["category"],
                        "action": norm["action"],
                        "count": 0,
                        "first_seen": norm["time"],
                        "last_seen": norm["time"],
                        "storage_tier": "cold_immutable_object",
                        "ttl_days": self.cold_ttl_days,
                    }
                bucket = cold_buckets[digest]
                bucket["count"] += 1
                bucket["last_seen"] = norm["time"]
            elif norm["action"] == "port_scan_drop":
                s_key = f"{norm['src_ip']}|{norm['asset_id']}"
                if s_key not in scan_buckets:
                    scan_buckets[s_key] = {
                        "time": norm["time"],
                        "last_seen": norm["time"],
                        "category": "network_scan_summary",
                        "severity": norm["severity"],
                        "src_ip": norm["src_ip"],
                        "dst_ports": set(),
                        "action": "port_scan_aggregated",
                        "asset_id": norm["asset_id"],
                        "drop_count": 0,
                        "signal_score": sig,
                    }
                sb = scan_buckets[s_key]
                sb["drop_count"] += 1
                sb["last_seen"] = norm["time"]
                sb["dst_ports"].add(norm["dst_port"])
            else:
                hot_events.append(norm)

        for sb in scan_buckets.values():
            sb["dst_ports"] = sorted(sb["dst_ports"])[:10]
            hot_events.append(sb)

        cold_summaries = list(cold_buckets.values())
        hot_bytes = sum(len(json.dumps(ev, separators=(",", ":")).encode("utf-8")) for ev in hot_events)
        cold_bytes = sum(len(json.dumps(cs, separators=(",", ":")).encode("utf-8")) for cs in cold_summaries)
        n_raw = len(raw_events)
        n_hot = len(hot_events)
        event_red = ((n_raw - n_hot) / n_raw) * 100.0
        byte_red = ((raw_bytes - hot_bytes) / raw_bytes) * 100.0 if raw_bytes > 0 else 0.0
        energy_saved = round(min(92.0, 0.65 * byte_red + 0.35 * event_red), 2)

        stats = PipelineStats(
            total_raw_events=n_raw,
            raw_bytes=raw_bytes,
            hot_tier_events=n_hot,
            hot_tier_bytes=hot_bytes,
            cold_archive_summaries=len(cold_summaries),
            cold_archive_bytes=cold_bytes,
            suppressed_rot_events=suppressed_rot,
            event_reduction_pct=round(event_red, 2),
            hot_byte_reduction_pct=round(byte_red, 2),
            estimated_siem_energy_saved_pct=energy_saved,
            theta_risk=self.theta_risk,
        )
        return {"stats": stats.to_dict(), "hot_events": hot_events[:50], "cold_summaries": cold_summaries[:25]}


def generate_synthetic_telemetry(count: int = 500, seed: int = 42) -> List[Dict[str, Any]]:
    """Generate routine, scan, and high-signal telemetry for testing."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    events: List[Dict[str, Any]] = []

    for i in range(count):
        ts = (base_time + timedelta(seconds=i)).isoformat()
        roll = rng.random()
        if roll < 0.55:
            cat = rng.choice(["health_check", "keepalive", "benign_dns", "routine_ntp"])
            events.append({
                "timestamp": ts, "category": cat, "severity": "info",
                "src_ip": f"10.0.{rng.randint(1,5)}.{rng.randint(10,90)}",
                "dst_port": rng.choice([53, 80, 123, 443]), "action": "allow",
                "asset_id": f"srv-{rng.randint(1,12):02d}", "message": f"Routine {cat} heartbeat OK",
                "debug_trace": None, "unused_tag": "", "redundant_padding": "x" * 96,
            })
        elif roll < 0.85:
            events.append({
                "timestamp": ts, "category": "firewall", "severity": "medium",
                "src_ip": rng.choice(["198.51.100.44", "203.0.113.77"]),
                "dst_port": rng.randint(20, 1024), "action": "port_scan_drop",
                "asset_id": "gw-edge-01", "message": "Inbound TCP SYN dropped by perimeter ACL",
                "redundant_padding": "y" * 64,
            })
        else:
            act = rng.choice(["exploit_attempt", "lateral_movement", "privilege_escalation", "malware_exec"])
            sev = "critical" if act in ("exploit_attempt", "malware_exec") else "high"
            events.append({
                "timestamp": ts, "category": "endpoint_xdr", "severity": sev,
                "src_ip": f"10.12.4.{rng.randint(2,40)}",
                "dst_port": rng.choice([22, 445, 3389, 8443]), "action": act,
                "asset_id": f"wkst-{rng.randint(101,120)}",
                "message": f"High-confidence {act} indicator detected",
            })
    return events
