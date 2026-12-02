"""Command-line interface for G-SEC evaluations."""

from __future__ import annotations

import argparse
import json

from gsec.ascon_lwc import run_iot_crypto_benchmark
from gsec.carbon_scheduler import CarbonAwareSOCOrchestrator, SecurityJob, run_green_ai_anomaly_scan
from gsec.governance import audit_ghost_assets
from gsec.metrics import SecurityCarbonInput, evaluate_csf_maturity, evaluate_gsei
from gsec.telemetry import EdgeTelemetryPreprocessor, generate_synthetic_telemetry


def main() -> None:
    parser = argparse.ArgumentParser(description="G-SEC Sustainable Cyber Defense CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sim = sub.add_parser("telemetry", help="Run Edge SIEM pre-processor simulation")
    p_sim.add_argument("--events", type=int, default=500)
    p_sim.add_argument("--theta", type=float, default=0.40)

    sub.add_parser("ascon", help="Run Ascon-AEAD128 and Hash256 benchmark")

    p_sched = sub.add_parser("schedule", help="Evaluate carbon-aware SOC workload routing")
    p_sched.add_argument("--priority", default="P3")
    p_sched.add_argument("--region", default="ap-south-1 (Coal-Heavy Peak)")
    p_sched.add_argument("--kwh", type=float, default=5.0)

    sub.add_parser("audit", help="Run GSEI, Green AI, Ghost Asset, and CSF maturity audit")

    args = parser.parse_args()

    if args.command == "telemetry":
        raw = generate_synthetic_telemetry(count=args.events)
        res = EdgeTelemetryPreprocessor(theta_risk=args.theta).process_batch(raw)
        print(json.dumps(res["stats"], indent=2))
    elif args.command == "ascon":
        print(json.dumps(run_iot_crypto_benchmark(), indent=2))
    elif args.command == "schedule":
        orch = CarbonAwareSOCOrchestrator()
        job = SecurityJob("CLI-JOB-01", "ml_retraining", args.priority, args.kwh, args.region)
        print(json.dumps(orch.schedule_job(job).to_dict(), indent=2))
    elif args.command == "audit":
        gsei = evaluate_gsei(
            SecurityCarbonInput(
                energy_kwh=1200.0, pue=1.24, grid_intensity_gco2=180.0,
                embodied_carbon_gco2=45000.0, functional_units=10.0,
                mitre_coverage=0.95, patch_sla_compliance=0.94,
                mttd_minutes=12.0, mttc_minutes=22.0,
            )
        ).to_dict()
        maturity = evaluate_csf_maturity(
            {"GOVERN": 4, "IDENTIFY": 4, "PROTECT": 4, "DETECT": 4, "RESPOND": 3, "RECOVER": 3}
        )
        print(json.dumps({
            "gsei": gsei,
            "green_ai": run_green_ai_anomaly_scan(),
            "ghost_assets": audit_ghost_assets(),
            "csf_maturity": maturity,
        }, indent=2))


if __name__ == "__main__":
    main()
