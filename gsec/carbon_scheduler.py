"""Carbon-aware SOC scheduling and Green AI anomaly analysis."""

from __future__ import annotations

import numpy as np
from dataclasses import dataclass, asdict
from typing import Any, Dict, List


DEFAULT_REGIONS: List[Dict[str, Any]] = [
    {"region": "eu-north-1 (Hydro/Wind)", "carbon_intensity": 28.0, "pue": 1.15, "data_residency": "EU"},
    {"region": "ca-central-1 (Hydro)", "carbon_intensity": 34.0, "pue": 1.18, "data_residency": "CA"},
    {"region": "us-west-2 (Hydro/Solar)", "carbon_intensity": 115.0, "pue": 1.20, "data_residency": "US"},
    {"region": "eu-central-1 (Mixed Grid)", "carbon_intensity": 365.0, "pue": 1.24, "data_residency": "EU"},
    {"region": "ap-south-1 (Coal-Heavy Peak)", "carbon_intensity": 640.0, "pue": 1.38, "data_residency": "IN"},
]


@dataclass
class SecurityJob:
    """A cybersecurity analytics or incident-response workload."""

    job_id: str
    job_type: str
    priority: str
    estimated_kwh: float
    home_region: str
    residency_locked: bool = False
    required_residency: str = "ANY"


@dataclass
class SchedulingDecision:
    """Result returned by the G-SEC workload router."""

    job_id: str
    priority: str
    execution_mode: str
    target_region: str
    defer_hours: int
    baseline_emissions_gco2: float
    optimized_emissions_gco2: float
    carbon_saved_gco2: float
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CarbonAwareSOCOrchestrator:
    """Scheduler for urgent SOAR work and deferrable security jobs."""

    def __init__(
        self,
        carbon_threshold_gco2: float = 150.0,
        regions: List[Dict[str, Any]] | None = None,
    ) -> None:
        self.carbon_threshold_gco2 = carbon_threshold_gco2
        self.regions = regions or DEFAULT_REGIONS
        self._region_map = {r["region"]: r for r in self.regions}

    def schedule_job(self, job: SecurityJob) -> SchedulingDecision:
        """Route a security job using priority and grid carbon intensity."""
        home = self._region_map.get(job.home_region, self.regions[0])
        baseline_gco2 = job.estimated_kwh * home["pue"] * home["carbon_intensity"]

        if job.priority.upper() in ("P1", "P2") or job.job_type == "soar_containment":
            return SchedulingDecision(
                job_id=job.job_id,
                priority=job.priority.upper(),
                execution_mode="IMMEDIATE_SURGICAL_SOAR",
                target_region=home["region"],
                defer_hours=0,
                baseline_emissions_gco2=round(baseline_gco2, 2),
                optimized_emissions_gco2=round(baseline_gco2, 2),
                carbon_saved_gco2=0.0,
                rationale="Security Non-Degradation enforced: P1/P2 critical containment executes immediately with micro-segmentation (zero carbon delay).",
            )

        if home["carbon_intensity"] <= self.carbon_threshold_gco2:
            return SchedulingDecision(
                job_id=job.job_id,
                priority=job.priority.upper(),
                execution_mode="LOCAL_LOW_CARBON_EXECUTION",
                target_region=home["region"],
                defer_hours=0,
                baseline_emissions_gco2=round(baseline_gco2, 2),
                optimized_emissions_gco2=round(baseline_gco2, 2),
                carbon_saved_gco2=0.0,
                rationale=f"Home grid intensity ({home['carbon_intensity']} gCO2e/kWh) is within threshold (<= {self.carbon_threshold_gco2}); executing immediately.",
            )

        eligible = [
            r for r in self.regions
            if not job.residency_locked or r["data_residency"] == job.required_residency
        ]
        best_region = min(eligible, key=lambda r: r["carbon_intensity"] * r["pue"])

        if best_region["carbon_intensity"] <= self.carbon_threshold_gco2 and best_region["region"] != home["region"]:
            opt_gco2 = job.estimated_kwh * best_region["pue"] * best_region["carbon_intensity"]
            saved = max(0.0, baseline_gco2 - opt_gco2)
            return SchedulingDecision(
                job_id=job.job_id,
                priority=job.priority.upper(),
                execution_mode="SPATIAL_CARBON_SHIFT",
                target_region=best_region["region"],
                defer_hours=0,
                baseline_emissions_gco2=round(baseline_gco2, 2),
                optimized_emissions_gco2=round(opt_gco2, 2),
                carbon_saved_gco2=round(saved, 2),
                rationale=f"Stateless batch job spatially shifted from {home['region']} ({home['carbon_intensity']} gCO2e/kWh) to {best_region['region']} ({best_region['carbon_intensity']} gCO2e/kWh).",
            )

        forecast_intensity = max(45.0, home["carbon_intensity"] * 0.58)
        opt_gco2 = job.estimated_kwh * home["pue"] * forecast_intensity
        saved = max(0.0, baseline_gco2 - opt_gco2)
        return SchedulingDecision(
            job_id=job.job_id,
            priority=job.priority.upper(),
            execution_mode="TEMPORAL_CARBON_SHIFT",
            target_region=home["region"],
            defer_hours=4,
            baseline_emissions_gco2=round(baseline_gco2, 2),
            optimized_emissions_gco2=round(opt_gco2, 2),
            carbon_saved_gco2=round(saved, 2),
            rationale=f"Residency-locked or no low-carbon peer; deferred +4h to forecasted renewable window (~{forecast_intensity:.0f} gCO2e/kWh).",
        )


def run_green_ai_anomaly_scan(n_flows: int = 250, seed: int = 7) -> Dict[str, Any]:
    """Run a compact INT8 anomaly detector over generated network-flow features."""
    rng = np.random.default_rng(seed)
    normal_n = int(n_flows * 0.94)
    anom_n = n_flows - normal_n

    normal_x = rng.normal(loc=[45.0, 18.0, 0.2, 2.4], scale=[12.0, 5.0, 0.4, 0.3], size=(normal_n, 4))
    anom_x = rng.normal(loc=[320.0, 140.0, 7.5, 4.6], scale=[50.0, 25.0, 2.0, 0.4], size=(anom_n, 4))
    features = np.vstack([normal_x, anom_x])

    f_min = features.min(axis=0)
    f_span = np.maximum(features.max(axis=0) - f_min, 1e-6)
    q_features = np.round(((features - f_min) / f_span) * 127.0).astype(np.int8)

    med = np.median(q_features, axis=0)
    mad = np.maximum(np.median(np.abs(q_features - med), axis=0), 1.0)
    scores = np.mean(np.abs(q_features - med) / mad, axis=1)
    detected_indices = np.where(scores > 2.8)[0].tolist()

    green_flops_m = round(n_flows * 0.012, 3)
    red_flops_m = round(n_flows * 4.800, 3)

    return {
        "flows_inspected": n_flows,
        "anomalies_flagged": len(detected_indices),
        "true_injected_anomalies": anom_n,
        "quantized_precision": "INT8",
        "green_ai_mflops": green_flops_m,
        "red_ai_baseline_mflops": red_flops_m,
        "compute_reduction_pct": round((1.0 - green_flops_m / red_flops_m) * 100.0, 2),
        "sample_flagged_indices": detected_indices[:10],
    }
