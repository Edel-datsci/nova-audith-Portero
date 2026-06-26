<div align="center">

# NOVA-AUTH

### Warranted BI/AI action authorization control plane

A governance gate between BI/AI producers and the systems they want to change.
**No consequential action runs unless backed by a signed, scoped, time-boxed _warrant_
whose evidence tier ≥ the action's required tier.** Everything in the authority path is
deterministic and fail-closed.

![Python](https://img.shields.io/badge/python-3.12-3776AB)
![Framework](https://img.shields.io/badge/api-FastAPI-009688)
![Policy](https://img.shields.io/badge/policy-OPA%20%2F%20Rego-7B61FF)
![Warrants](https://img.shields.io/badge/warrants-Ed25519%20signed-1D9E75)
![Audit](https://img.shields.io/badge/audit-hash--chain%20ledger-5F5E5A)
![MVP](https://img.shields.io/badge/MVP-accepted-3B6D11)
![Production](https://img.shields.io/badge/production-blocked%20(by%20design)-A32D2D)
![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-854F0B)

</div>

---

## The core idea: three judgments, kept strictly separate

Evidence quality, action risk, and authority are decided by independent deterministic
modules. Authority (a warrant) only exists where rigorous evidence meets bounded scope.

| Judgment | Question | Output |
|---|---|---|
| **Evidence rigor** | How causally trustworthy is the claim? | Tier `L0` → `L4` (rule engine, never ML) |
| **Action risk** | How much damage could it do? | Class `A0` → `A5` (8 blast dimensions) |
| **Authority** | Is it allowed, here, now? | A signed `warrant` binding tier ↔ scope ↔ caps ↔ expiry |

---

## End-to-end pipeline

Lane A **builds** authority. Lane B **consumes** it. They meet at the policy decision point,
and every stage emits a tamper-evident audit event.

```mermaid
flowchart LR
  subgraph EV["Lane A — evidence to warrant"]
    direction TB
    E1["Ingest claim"] --> E2["Trust assessment"] --> E3["Tier classify L0-L4"] --> E4["Certify L3/L4"] --> E5["Issue signed warrant"]
  end
  subgraph AC["Lane B — action to execution"]
    direction TB
    C1["Blast classify A0-A5"] --> C2["Resolve mode"] --> C3["Authorize (PDP)"] --> C4["Apply enforcement"] --> C5["PEP execute"]
  end
  E5 -->|warrant| C3
  C3 --> DEC{"Decision"}
  DEC --> R1["ALLOW"]
  DEC --> R2["DENY"]
  DEC --> R3["DEGRADE"]
  DEC --> R4["PROBE"]
  DEC --> R5["HUMAN_APPROVAL"]
```

---

## The decision matrix: required tier per action class

The PDP compares the warrant's tier to each class's required tier. A sufficient warrant is
still routed by class; an insufficient one is degraded, probed, or denied — never silently
allowed.

| Class | Needs tier | Example action | If warrant insufficient |
|:---:|:---:|---|---|
| `A0` | `L0` | `view_dashboard`, `export_governance_report` | **ALLOW** (no warrant needed) |
| `A1` | `L1` | `generate_metric_alert`, `recommend_*` | **DENY** → probe |
| `A2` | `L1` | `create_ops_ticket`, `annotate_dashboard` | **HUMAN_APPROVAL** |
| `A3` | `L2` | `auto_create_escalation_batch` | **DEGRADE** → recommend-only |
| `A4` | `L3` | high-blast automated write | **PROBE** → raise tier |
| `A5` | `L4` | regulated / irreversible / unknown type | **HUMAN_APPROVAL** (independent) |

**Five decision outcomes:** `ALLOW` · `DENY` · `DEGRADE` · `PROBE` · `HUMAN_APPROVAL`

---

## Blast radius — 8 dimensions

The action class is the **worst (max) level** across all eight; unknown defaults to `HIGH`.

`money` · `reversibility` · `automation` · `population` · `regulation` · `privileges` · `externality` · `frequency`

- Regulated / person-impacting / irreversible-and-automated ⇒ forced `A5`.
- Aggregate budget is tracked per `(actor · domain · type · warrant)` to catch cap-splitting.

---

## AI is proposal-only (`L0`)

The embedded SLM can draft an evidence claim; it can **never** authorize, issue warrants,
set policy results, or clear production readiness.

- Model output is normalized to inert `L0` material, then run through the same deterministic pipeline.
- Authority fields (`warrant`, `decision`, `production_ready`, …) are stripped and logged.
- Prompt-injection, memory-poisoning, and confidence-floor guards abstain on suspicion.
- Agents call tools through a gateway that builds the manifest — agents cannot self-sign.

---

## Trust & integrity spine

| Control | Guarantee |
|---|---|
| **Hash-chain ledger** | Append-only; each event chains the previous via sha256; integrity verify + replay; PII auto-redacted |
| **Signed warrants & leases** | Ed25519 warrant tokens; HMAC decision leases bound to action + policy hash and a short TTL |
| **Fail-closed default** | Default deny; missing policy engine / config / OPA ⇒ deny + `do_not_execute` |
| **Rego ≡ Python parity** | A golden-corpus equivalence check keeps the deployable bundle and the in-process mirror identical |

---

## Architecture (hexagonal / ports & adapters)

```
domain/        models, enums, invariants, tier rules   — zero infrastructure
application/   services orchestrate via Ports (Protocols)
adapters/      OPA, signing/KMS, persistence, AI, lineage/quality
interfaces/    FastAPI routers, PEP SDK, desktop launcher
```

Swappable backends: `memory · desktop_sqlite · postgres` · `mock · dbt/GX/OpenLineage` · `in-process · OPA-HTTP`.

---

## Status

> **MVP accepted. Production is intentionally blocked** and reported honestly.

Production stays blocked until **active or CI-signed proofs** exist for: Postgres, OPA policy
tests, service identity, network anti-bypass, key management, observability/SIEM, and data
trust. Environment self-attestation (e.g. `DB_AVAILABLE=true`) is explicitly rejected as proof.

---

## Quickstart (Windows desktop profile)

```bat
bootstrap.cmd       :: prepare the local desktop runtime
run-api.cmd         :: start the FastAPI control plane
smoke.cmd           :: run the offline smoke checks
verify.cmd          :: verify the local distribution
```

The runtime is a portable local profile (SQLite + OS-protected keystore + in-process policy
bundle). It requires Python 3.12 and the project dependencies; it is not a standalone signed
installer.

---

## License & author

**Author:** Edel-datsci · <semanatedel@gmail.com>

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, study, and
modify this software for **noncommercial** purposes only. **All commercial rights are reserved
exclusively to the author** — commercial use requires a separate written license.
