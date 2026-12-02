"""FastAPI server and REST API for G-SEC."""

from __future__ import annotations

import os
from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from gsec.ascon_lwc import (
    ascon_aead128_decrypt,
    ascon_aead128_encrypt,
    ascon_hash256,
    run_iot_crypto_benchmark,
)
from gsec.carbon_scheduler import (
    DEFAULT_REGIONS,
    CarbonAwareSOCOrchestrator,
    SecurityJob,
    run_green_ai_anomaly_scan,
)
from gsec.governance import audit_ghost_assets, get_ims_compliance_checklist, get_roadmap_phases
from gsec.metrics import SecurityCarbonInput, evaluate_csf_maturity, evaluate_gsei, get_tradeoff_catalog
from gsec.telemetry import EdgeTelemetryPreprocessor, generate_synthetic_telemetry

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

app = FastAPI(
    title="G-SEC: Sustainable Cyber Defense Platform",
    description="Operational implementation of the Green & Sustainable Enterprise Cybersecurity (G-SEC) Strategic Framework.",
    version="1.0.0",
)

if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class GSEIRequest(BaseModel):
    energy_kwh: float = Field(1200.0, ge=0)
    pue: float = Field(1.24, ge=1.0)
    grid_intensity_gco2: float = Field(180.0, ge=0)
    embodied_carbon_gco2: float = Field(45000.0, ge=0)
    functional_units: float = Field(10.0, gt=0)
    mitre_coverage: float = Field(0.95, ge=0, le=1)
    patch_sla_compliance: float = Field(0.94, ge=0, le=1)
    mttd_minutes: float = Field(12.0, ge=0)
    mttc_minutes: float = Field(22.0, ge=0)
    s_eff_floor: float = Field(0.80, ge=0, le=1)


class TelemetryRequest(BaseModel):
    event_count: int = Field(500, ge=10, le=5000)
    theta_risk: float = Field(0.40, ge=0.0, le=1.0)
    cold_ttl_days: int = Field(90, ge=1, le=3650)
    seed: int = 42


class ScheduleRequest(BaseModel):
    job_id: str = "SOC-JOB-101"
    job_type: str = "ml_retraining"
    priority: str = "P3"
    estimated_kwh: float = Field(4.5, gt=0)
    home_region: str = "ap-south-1 (Coal-Heavy Peak)"
    carbon_threshold_gco2: float = Field(150.0, ge=10)
    residency_locked: bool = False
    required_residency: str = "EU"


class AsconCryptoRequest(BaseModel):
    plaintext: str = "Substation-04|Voltage:229.4V|Status:OK"
    associated_data: str = "OT-GRID-HDR-v1"
    iterations: int = Field(200, ge=10, le=2000)


class MaturityRequest(BaseModel):
    scores: Dict[str, int]


@app.get("/", include_in_schema=False)
def root():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if os.path.isfile(index_path):
        return FileResponse(index_path)
    return {"message": "G-SEC API is running. Visit /docs for OpenAPI documentation."}


@app.get("/api/health")
def health():
    return {"status": "ok", "framework": "G-SEC", "version": "1.0.0"}


@app.post("/api/gsei")
def api_evaluate_gsei(req: GSEIRequest):
    try:
        res = evaluate_gsei(SecurityCarbonInput(**req.model_dump()))
        return res.to_dict()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/telemetry/simulate")
def api_simulate_telemetry(req: TelemetryRequest):
    raw = generate_synthetic_telemetry(count=req.event_count, seed=req.seed)
    processor = EdgeTelemetryPreprocessor(theta_risk=req.theta_risk, cold_ttl_days=req.cold_ttl_days)
    return processor.process_batch(raw)


@app.get("/api/carbon/regions")
def api_carbon_regions():
    return {"regions": DEFAULT_REGIONS}


@app.post("/api/carbon/schedule")
def api_carbon_schedule(req: ScheduleRequest):
    orchestrator = CarbonAwareSOCOrchestrator(carbon_threshold_gco2=req.carbon_threshold_gco2)
    job = SecurityJob(
        job_id=req.job_id,
        job_type=req.job_type,
        priority=req.priority,
        estimated_kwh=req.estimated_kwh,
        home_region=req.home_region,
        residency_locked=req.residency_locked,
        required_residency=req.required_residency,
    )
    return orchestrator.schedule_job(job).to_dict()


@app.get("/api/green-ai/scan")
def api_green_ai_scan(n_flows: int = 250):
    if n_flows < 20 or n_flows > 5000:
        raise HTTPException(status_code=400, detail="n_flows must be between 20 and 5000.")
    return run_green_ai_anomaly_scan(n_flows=n_flows)


@app.post("/api/ascon/benchmark")
def api_ascon_benchmark(req: AsconCryptoRequest):
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    pt_bytes = req.plaintext.encode("utf-8")
    ad_bytes = req.associated_data.encode("utf-8")

    ct, tag = ascon_aead128_encrypt(key, nonce, ad_bytes, pt_bytes)
    recovered = ascon_aead128_decrypt(key, nonce, ad_bytes, ct, tag).decode("utf-8")
    digest = ascon_hash256(pt_bytes).hex()
    bench = run_iot_crypto_benchmark(payload_bytes=max(16, len(pt_bytes)), iterations=req.iterations)

    return {
        "demo": {
            "plaintext": req.plaintext,
            "associated_data": req.associated_data,
            "ciphertext_hex": ct.hex(),
            "tag_hex": tag.hex(),
            "decrypted_verified": recovered == req.plaintext,
            "ascon_hash256": digest,
        },
        "benchmark": bench,
    }


@app.post("/api/governance/maturity")
def api_maturity(req: MaturityRequest):
    return evaluate_csf_maturity(req.scores)


@app.get("/api/governance/overview")
def api_governance_overview():
    return {
        "ghost_audit": audit_ghost_assets(),
        "ims_checklist": get_ims_compliance_checklist(),
        "roadmap": get_roadmap_phases(),
        "tradeoff_matrix": get_tradeoff_catalog(),
    }


@app.get("/api/report/export")
def api_export_report():
    legacy = evaluate_gsei(
        SecurityCarbonInput(
            energy_kwh=2850.0,
            pue=1.56,
            grid_intensity_gco2=365.0,
            embodied_carbon_gco2=90000.0,
            functional_units=10.0,
            mitre_coverage=0.88,
            patch_sla_compliance=0.85,
            mttd_minutes=28.0,
            mttc_minutes=54.0,
        )
    ).to_dict()
    target = evaluate_gsei(
        SecurityCarbonInput(
            energy_kwh=1200.0,
            pue=1.24,
            grid_intensity_gco2=180.0,
            embodied_carbon_gco2=45000.0,
            functional_units=10.0,
            mitre_coverage=0.95,
            patch_sla_compliance=0.94,
            mttd_minutes=12.0,
            mttc_minutes=22.0,
        )
    ).to_dict()
    return JSONResponse(
        content={
            "standard_alignment": ["NIST CSF 2.0", "ISO/IEC 21031:2024", "NIST SP 800-232", "ISO/IEC 27001", "ISO 14001"],
            "legacy_baseline": legacy,
            "gsec_target": target,
            "ghost_asset_audit": audit_ghost_assets(),
            "ims_controls": get_ims_compliance_checklist(),
        }
    )
