---
name: Security / Isolation Finding
about: Report a tenant-isolation bypass, PII leak, guardrail evasion, or auth vulnerability.
title: "[security]: "
labels: ["security"]
---

> **Do not post unredacted exploit payloads against live deployments or real tenant secrets.**

## Affected Layer

- [ ] L1 / Auth / RBAC (`auth.py`, `rbac.py`, `tenancy.py`)
- [ ] L2 / PostgreSQL RLS & Composite FKs (`db/rls.py`, migrations)
- [ ] L3 / Guardrails & Spotlighting (`guard/`)
- [ ] L4 / PII Engine (`privacy/`)
- [ ] L5 / Output Guard / Canary Tripwires
- [ ] L6 / Envelope Encryption & KMS (`core/crypto.py`)
- [ ] Supply Chain / CI / Terraform (`ops/`)

## Minimal Reproduction & Prover Vector

<!-- Describe how to reproduce deterministically against MockLLMProvider / Testcontainers and propose a Prover or Gauntlet regression seed. -->
