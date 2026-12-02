"""Metrics for SCI_sec, GSEI, and NIST CSF 2.0 maturity."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List


CSF_FUNCTIONS = ("GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER")

MATURITY_LABELS = {
    1: "Level 1: Ad-Hoc / Carbon-Blind",
    2: "Level 2: Aware / Inventory-Mapped",
    3: "Level 3: Standardized / SCI-Measured",
    4: "Level 4: Carbon-Adaptive / Automated",
    5: "Level 5: Regenerative / Net-Zero Resilient",
}


@dataclass(frozen=True)
class SecurityCarbonInput:
    """Inputs for SCI_sec and GSEI calculations."""

    energy_kwh: float
    pue: float
    grid_intensity_gco2: float
    embodied_carbon_gco2: float
    functional_units: float
    mitre_coverage: float
    patch_sla_compliance: float
    mttd_minutes: float
    mttc_minutes: float
    s_eff_floor: float = 0.80


@dataclass(frozen=True)
class SecurityCarbonResult:
    """SCI_sec, GSEI, and Security Non-Degradation results."""

    effective_energy_kwh: float
    operational_emissions_gco2: float
    total_emissions_gco2: float
    sci_sec: float
    s_eff: float
    gsei: float
    non_degradation_passed: bool
    warnings: List[str]

    def to_dict(self) -> Dict:
        return asdict(self)


def compute_security_effectiveness(mitre_coverage: float, patch_sla_compliance: float, mttd_minutes: float, mttc_minutes: float) -> float:
    """Compute composite Security Effectiveness Score S_eff in [0, 1]."""
    cov = min(max(mitre_coverage, 0.0), 1.0)
    patch = min(max(patch_sla_compliance, 0.0), 1.0)
    mttd_score = 1.0 / (1.0 + max(mttd_minutes, 0.0) / 30.0)
    mttc_score = 1.0 / (1.0 + max(mttc_minutes, 0.0) / 60.0)
    speed_score = 0.5 * mttd_score + 0.5 * mttc_score
    return round(0.40 * cov + 0.25 * patch + 0.35 * speed_score, 4)


def evaluate_gsei(params: SecurityCarbonInput) -> SecurityCarbonResult:
    """Calculate SCI_sec and GSEI from the supplied security and energy inputs."""
    if params.functional_units <= 0:
        raise ValueError("functional_units (R_sec) must be strictly positive.")
    if params.pue < 1.0:
        raise ValueError("pue must be >= 1.0.")
    if params.energy_kwh < 0 or params.grid_intensity_gco2 < 0 or params.embodied_carbon_gco2 < 0:
        raise ValueError("Energy, grid intensity, and embodied carbon must be non-negative.")

    effective_energy = params.energy_kwh * params.pue
    operational_gco2 = effective_energy * params.grid_intensity_gco2
    total_gco2 = operational_gco2 + params.embodied_carbon_gco2
    sci_sec = total_gco2 / params.functional_units
    s_eff = compute_security_effectiveness(params.mitre_coverage, params.patch_sla_compliance, params.mttd_minutes, params.mttc_minutes)

    warnings: List[str] = []
    gsei = float("inf") if sci_sec <= 0 else (s_eff * 100.0) / sci_sec
    non_deg_ok = s_eff >= params.s_eff_floor

    if not non_deg_ok:
        warnings.append(f"SECURITY NON-DEGRADATION VIOLATION: S_eff ({s_eff:.3f}) is below policy floor ({params.s_eff_floor:.3f}).")
    if params.pue > 1.40:
        warnings.append(f"High facility PUE ({params.pue:.2f}); consider migrating security workloads to hyperscale/low-PUE regions (<= 1.30).")

    return SecurityCarbonResult(
        effective_energy_kwh=round(effective_energy, 3),
        operational_emissions_gco2=round(operational_gco2, 2),
        total_emissions_gco2=round(total_gco2, 2),
        sci_sec=round(sci_sec, 4),
        s_eff=s_eff,
        gsei=round(gsei, 4) if gsei != float("inf") else 999999.0,
        non_degradation_passed=non_deg_ok,
        warnings=warnings,
    )


def evaluate_csf_maturity(scores: Dict[str, int]) -> Dict:
    """Evaluate G-SEC maturity across the six NIST CSF 2.0 functions."""
    normalized: Dict[str, int] = {}
    for fn in CSF_FUNCTIONS:
        raw = int(scores.get(fn, 1))
        normalized[fn] = min(max(raw, 1), 5)

    avg_score = sum(normalized.values()) / len(CSF_FUNCTIONS)
    overall_tier = min(max(int(round(avg_score)), 1), 5)
    weakest = min(normalized, key=lambda k: normalized[k])

    recommendations = {
        "GOVERN": "Establish a joint CISO-CSO charter and enforce PUE/SCI disclosure clauses in MSSP/cloud SLAs.",
        "IDENTIFY": "Run automated CMDB sweeps to tag idle VMs, zombie containers, and uninventoried ROT data.",
        "PROTECT": "Consolidate overlapping endpoint agents into unified XDR and deploy NIST SP 800-232 Ascon on IoT/OT.",
        "DETECT": "Deploy OCSF edge pre-processing to filter ROT logs and prune stale SIEM correlation rules.",
        "RESPOND": "Replace full-site reboots/cloning with SOAR surgical micro-isolation and volatile memory triage.",
        "RECOVER": "Move Tier-2/3 mirrors to immutable cold storage and enforce NIST SP 800-88 circular ITAD.",
    }

    return {
        "function_scores": normalized,
        "average_score": round(avg_score, 2),
        "overall_tier": overall_tier,
        "tier_label": MATURITY_LABELS[overall_tier],
        "weakest_function": weakest,
        "priority_recommendation": recommendations[weakest],
    }


def get_tradeoff_catalog() -> List[Dict]:
    """Return the G-SEC security-sustainability control matrix."""
    return [
        {"control": "Ghost Asset Decommissioning", "green_impact": 8.4, "security_efficacy": 8.6, "quadrant": "Win-Win Priority"},
        {"control": "Edge SIEM Filtering & ROT Purge", "green_impact": 7.7, "security_efficacy": 7.3, "quadrant": "Win-Win Priority"},
        {"control": "Unified XDR Agent Consolidation", "green_impact": 6.4, "security_efficacy": 8.1, "quadrant": "Win-Win Priority"},
        {"control": "NIST SP 800-232 Ascon LWC (IoT/OT)", "green_impact": 8.8, "security_efficacy": 6.3, "quadrant": "Win-Win Priority"},
        {"control": "Carbon-Shifted Green AI ML Training", "green_impact": 6.0, "security_efficacy": 5.9, "quadrant": "Win-Win Priority"},
        {"control": "Real-Time Zero Trust Auth", "green_impact": 3.4, "security_efficacy": 8.4, "quadrant": "Security Essential"},
        {"control": "Post-Quantum Cryptography (PQC)", "green_impact": 2.3, "security_efficacy": 7.1, "quadrant": "Security Essential"},
        {"control": "Aggressive Blind Log Truncation", "green_impact": 7.9, "security_efficacy": 3.2, "quadrant": "Green Caution Zone"},
        {"control": "Always-On Hot Dual-Mirrors (Tier-3)", "green_impact": 2.0, "security_efficacy": 2.5, "quadrant": "Legacy / Avoid"},
    ]
}
