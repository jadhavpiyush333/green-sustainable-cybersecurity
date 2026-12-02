"""Tests for the G-SEC platform."""

import pytest
from fastapi.testclient import TestClient

from gsec.api import app
from gsec.ascon_lwc import ascon_aead128_decrypt, ascon_aead128_encrypt, ascon_hash256
from gsec.carbon_scheduler import CarbonAwareSOCOrchestrator, SecurityJob, run_green_ai_anomaly_scan
from gsec.metrics import SecurityCarbonInput, evaluate_csf_maturity, evaluate_gsei
from gsec.telemetry import EdgeTelemetryPreprocessor, generate_synthetic_telemetry


client = TestClient(app)


def test_gsei_calculation_and_non_degradation_gate():
    good = evaluate_gsei(
        SecurityCarbonInput(
            energy_kwh=1200.0, pue=1.24, grid_intensity_gco2=180.0,
            embodied_carbon_gco2=45000.0, functional_units=10.0,
            mitre_coverage=0.95, patch_sla_compliance=0.94,
            mttd_minutes=12.0, mttc_minutes=22.0, s_eff_floor=0.80,
        )
    )
    assert good.non_degradation_passed is True
    assert good.sci_sec > 0
    assert good.gsei > 0

    degraded = evaluate_gsei(
        SecurityCarbonInput(
            energy_kwh=500.0, pue=1.20, grid_intensity_gco2=100.0,
            embodied_carbon_gco2=10000.0, functional_units=10.0,
            mitre_coverage=0.35, patch_sla_compliance=0.40,
            mttd_minutes=90.0, mttc_minutes=180.0, s_eff_floor=0.80,
        )
    )
    assert degraded.non_degradation_passed is False
    assert any("VIOLATION" in w for w in degraded.warnings)


def test_edge_telemetry_preserves_critical_alerts_and_reduces_rot():
    raw = generate_synthetic_telemetry(count=300, seed=42)
    res = EdgeTelemetryPreprocessor(theta_risk=0.40).process_batch(raw)
    stats = res["stats"]
    assert stats["total_raw_events"] == 300
    assert stats["hot_tier_events"] < 300
    assert stats["hot_byte_reduction_pct"] > 50.0
    assert stats["suppressed_rot_events"] > 0


def test_carbon_scheduler_p1_never_deferred():
    orch = CarbonAwareSOCOrchestrator(carbon_threshold_gco2=150.0)
    p1 = SecurityJob("INC-911", "soar_containment", "P1", 2.0, "ap-south-1 (Coal-Heavy Peak)")
    dec_p1 = orch.schedule_job(p1)
    assert dec_p1.execution_mode == "IMMEDIATE_SURGICAL_SOAR"
    assert dec_p1.defer_hours == 0

    p3 = SecurityJob("HUNT-01", "ml_retraining", "P3", 10.0, "ap-south-1 (Coal-Heavy Peak)")
    dec_p3 = orch.schedule_job(p3)
    assert dec_p3.execution_mode == "SPATIAL_CARBON_SHIFT"
    assert dec_p3.carbon_saved_gco2 > 0

    p3_locked = SecurityJob(
        "HUNT-EU", "vuln_scan", "P3", 10.0, "eu-central-1 (Mixed Grid)",
        residency_locked=True, required_residency="EU",
    )
    dec_locked = orch.schedule_job(p3_locked)
    assert dec_locked.execution_mode in ("SPATIAL_CARBON_SHIFT", "TEMPORAL_CARBON_SHIFT")
    assert dec_locked.carbon_saved_gco2 > 0


def test_green_ai_anomaly_scan():
    res = run_green_ai_anomaly_scan(n_flows=200)
    assert res["flows_inspected"] == 200
    assert res["anomalies_flagged"] > 0
    assert res["compute_reduction_pct"] > 90.0


def test_ascon_aead128_roundtrip_and_tamper_detection():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    aad = b"OT-SUBSTATION"
    pt = b"Breaker-12:CLOSED;Load:74.2%"

    ct, tag = ascon_aead128_encrypt(key, nonce, aad, pt)
    recovered = ascon_aead128_decrypt(key, nonce, aad, ct, tag)
    assert recovered == pt

    bad_tag = bytes([tag[0] ^ 0xFF]) + tag[1:]
    with pytest.raises(ValueError):
        ascon_aead128_decrypt(key, nonce, aad, ct, bad_tag)

    digest = ascon_hash256(pt)
    assert len(digest) == 32


def test_csf_maturity_and_fastapi_endpoints():
    mat = evaluate_csf_maturity({"GOVERN": 4, "IDENTIFY": 3, "PROTECT": 4, "DETECT": 4, "RESPOND": 3, "RECOVER": 3})
    assert mat["overall_tier"] in (3, 4)

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["framework"] == "G-SEC"

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "G-SEC Command Center" in r_root.text

    r_gsei = client.post("/api/gsei", json={})
    assert r_gsei.status_code == 200

    r_tel = client.post("/api/telemetry/simulate", json={"event_count": 200, "theta_risk": 0.4})
    assert r_tel.status_code == 200

    r_ascon = client.post("/api/ascon/benchmark", json={"iterations": 20})
    assert r_ascon.status_code == 200
    assert r_ascon.json()["demo"]["decrypted_verified"] is True

    r_exp = client.get("/api/report/export")
    assert r_exp.status_code == 200
    assert "gsec_target" in r_exp.json()
