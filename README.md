# Mini Policy Engine

A lightweight **Kubernetes Validating & Mutating Admission Policy Engine** — built as the live engineering project for **Welcome Wave** onboarding demos.

Policies are declared in YAML (`policies/`), resources are mutated with default ownership labels (`engine/mutate.py`), validated against every matching rule without short-circuiting (`engine/validate.py`), and answered as Kubernetes `AdmissionReview` v1 responses (`webhooks/server.py`).

## Quickstart

```bash
pip install -r requirements.txt pytest
pytest -v
python -m webhooks.server
```

## Architecture

- **`engine/policy.py`** — Policy & Rule dataclasses and YAML loader.
- **`engine/mutate.py`** — Attaches `DEFAULT_LABELS` (`managed-by: mini-policy-engine`) and builds RFC 6902 JSONPatches.
- **`engine/validate.py`** — Evaluates namespace, label, privileged container, registry, and resource limit rules. Never raises inside validation; returns every violation together.
- **`webhooks/server.py`** — HTTP admission server (`POST /validate`, `POST /mutate`, `GET /healthz`).
- **`docs/`** — [Architecture](docs/ARCHITECTURE.md), [Contributing](docs/CONTRIBUTING.md), [On-Call Rota](docs/ONCALL.md).
