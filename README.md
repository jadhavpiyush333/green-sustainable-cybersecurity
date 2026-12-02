# G-SEC — Green & Sustainable Enterprise Cybersecurity

A strategic framework and working Python implementation for sustainable cyber defense.

G-SEC combines enterprise cybersecurity with energy and carbon awareness through security carbon metrics, smart telemetry, carbon-aware scheduling, Green AI anomaly detection, lightweight cryptography, and governance controls.

## Research

**A Strategic Framework for Sustainable Cyber Defense: Integrating Green Computing Practices with Modern Enterprise Cybersecurity**

The repository includes the research framework and executable implementation.

## Main components

- **Security carbon metrics** — SCI_sec and GSEI calculations.
- **Smart telemetry** — risk-based filtering and telemetry reduction.
- **Carbon-aware scheduling** — scheduling for eligible security workloads while preserving security priorities.
- **Green AI** — an INT8-oriented anomaly-detection path for lower-compute security analytics.
- **Lightweight cryptography** — Ascon-AEAD128 and Ascon-Hash256 workflow.
- **Governance** — G-SEC maturity, ISO/IEC 27001 and ISO 14001-oriented checks.

## Technology

- Python
- FastAPI
- Pydantic
- pytest
- NIST CSF 2.0
- ISO/IEC 21031:2024 Software Carbon Intensity
- NIST SP 800-232
- ISO/IEC 27001
- ISO 14001

## Project structure

```text
green-sustainable-cybersecurity/
├── GSEC_Research_Framework.docx
├── README.md
├── requirements.txt
├── run_gsec.py
├── gsec/
│   ├── __init__.py
│   ├── api.py
│   ├── ascon_lwc.py
│   ├── carbon_scheduler.py
│   ├── cli.py
│   ├── governance.py
│   ├── metrics.py
│   └── telemetry.py
└── tests/
    └── test_gsec.py
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```bash
python run_gsec.py
```

API: `http://127.0.0.1:8000`

Interactive API documentation: `http://127.0.0.1:8000/docs`

## CLI

```bash
python -m gsec.cli --help
python -m gsec.cli telemetry --events 1000 --theta 0.40
python -m gsec.cli ascon
python -m gsec.cli schedule --priority P3
python -m gsec.cli audit
```

## Tests

```bash
python -m pytest -v
```

## Research framework

The research connects G-SEC with NIST CSF 2.0, Software Carbon Intensity, lightweight cryptography, Green AI, security telemetry reduction, carbon-aware workloads, and integrated security/environmental governance.

The research document is included as `GSEC_Research_Framework.docx`.

## Security and sustainability principle

G-SEC treats sustainability as an operational consideration alongside cybersecurity. Security-critical work remains prioritized; carbon-aware optimization is intended for workloads where delaying or shifting work does not compromise required security outcomes.

## Status

This repository is a research and engineering project. Validate the implementation against the threat model and operational requirements of any production environment before deployment.

## Author

**Piyush Jadhav**

G-SEC — Green & Sustainable Enterprise Cybersecurity
