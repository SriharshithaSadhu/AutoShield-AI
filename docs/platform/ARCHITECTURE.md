# AutoShield AI platform architecture

## Current vertical slice

```text
Server-approved chronological CSV (licensed historical development data)
  -> bounded completed-flow parser (up to 1,000 records / 1s evidence-time span)
  -> existing frozen BehavioralRuntime, independent state per replay
  -> transactional runs + observations + model alarms
  -> authenticated FastAPI HTTP + WebSocket overview snapshots
  -> React/TypeScript console, operator feedback, persistent audit trail
```

This is accelerated offline replay, not wall-clock live batching. Predictions use completed summaries; arrival is explicitly the idealized flow-end proxy. No actual packet collector or one-second network-to-browser guarantee is claimed. Source labels and attack types are excluded from inference. A replay always starts with empty history; it is not a resumed live sensor session.

The reused modules are [runtime](../../src/autoshield/runtime.py), [observer](../../src/autoshield/observation.py), [features](../../src/autoshield/features.py), and [native scoring](../../src/autoshield/scoring.py). New integration lives under [platform](../../src/autoshield/platform/). Historical source and results remain unchanged.

## Module contracts and status

| Module | Existing evidence / classification | Product integration |
|---|---|---|
| A Data/sensor | Completed-flow parsing and ordering validated by engineering tests; exporter compatibility is source-specific | Approved CSV prefix integrated; live NetFlow, PCAP extraction and Zeek adapters missing |
| B Observability | Empirical ambiguity and data audit reusable as diagnostics; future infeasibility guarantee unsupported | Historical audit documentation; no automatic search stop |
| C AutoML | Grouped evaluation, MOPSO and random-search experiments implemented; no optimizer superiority | Bounded two-configuration reference jobs integrated and tested; original optimizers not yet exposed as app jobs |
| D Deployment optimization | Resource/Pareto helpers reusable; empirical feasibility varies by protocol | Fixed original constraints and explicit rejection reasons visible; no qualified champion |
| E Detection | NF flow/hybrid models fail deployment constraints; corrected CSE reconstruction reproduces historical results | Separate NF and CSE telemetry adapters; all 2,191,401 CSE evaluation predictions verified through application; no live qualification |
| F Reliability | Calibration and operating-point studies exist; sampling assumptions matter | Historical measurements linked; live quality unknown, certification missing |
| G Health/drift | Distribution/error monitors exist in experimental runners | Event connectivity and backend resources exposed; degradation diagnosis not integrated |
| H Feedback | Reviewer allocation implemented but unreliable advantage | One review per observation, explicit reviewer/evidence provenance; no claimed active-learning policy |
| I Adaptation | Many negative experiments preserved | Explicit profile-scoped approval, atomic activation and rollback implemented; autonomous retraining/switching missing |
| J Audit | Research ledgers and artifact hashes reusable | Persistent replay/review/rejection events integrated; model prediction explanations not fabricated |
| K Runtime | Causal bounded memory/native batch scoring tested; desktop benchmark exists | Single-process replay worker integrated; Pi device measurements unavailable |
| L Application | Previously missing | React console, FastAPI, SQL persistence and authenticated WebSocket integrated |

## States and failure behavior

- Replay: `queued -> running -> completed | failed`; restart marks unfinished jobs `interrupted`. Already committed batches remain traceable under a failed/interrupted run. No silent reordering or claim of complete coverage.
- Deployment: versioned evidence supports unqualified, pending, insufficient, qualified-for-profile, deployed and retired states. All models lack live qualification. CSE can qualify for the measured historical desktop replay profile. Approval/reason and expected revision are required; failed switches preserve the active pointer. Running jobs retain their snapshot.
- Health: no live sensor; no verified current population accuracy/recall/FPR. Reviewed events are selected observations, not an unbiased quality estimate.
- Feedback: observation must exist; repeated review returns 409. Reviewer/evidence are operator assertions, not automatically authenticated external ground truth. Full multi-user roles and adjudication remain future work.
- Storage: SQLite WAL and batch inserts are tested for local development. SQLAlchemy PostgreSQL configuration is prepared; Docker/PostgreSQL execution is not validated on this machine because Docker is unavailable.
- Reference search: queued/running jobs can complete, fail or be cooperatively cancelled between stages; unfinished jobs become interrupted after restart. At most two fixed configurations use the configured NF development caches. Selection is locked before separate calibration/diagnostic access. Cached evaluation.npz is previously explored NF development data, not protected UNSW evaluation.
- New candidate weights stay under ignored platform_state/candidates/, with SHA256 identities in SQL. Server-owned candidates register into a checksum-addressed archive. No browser-uploaded weights are accepted. Missing evidence blocks eligibility; the failed reference winner cannot be activated. Failed/cancelled jobs may leave partial research artifacts; retention/cleanup remains operational work.

## Security and operational boundary

Loopback binding by default; a private operator bearer token is required for data and state-changing endpoints. WebSocket authenticates its first message rather than placing credentials in URLs. No arbitrary server path, model-upload deserialization or user-supplied model artifact is accepted. Only bundled or server-owned search artifacts with verified hashes and compatible schemas enter the registry. Raw telemetry is not redistributed.

The prototype has one replay worker and one operator privilege level. It is not a hardened multi-tenant service. In-memory jobs are not durable workers, search cancellation is cooperative and replay cancellation is absent. Database schema migration tooling is not yet installed, audit rows are application records rather than tamper-proof evidence, and retention/backups need operational design. Do not expose it publicly without the remaining authentication, authorization, TLS and operational work.

## Research preservation

The 473,085 protected UNSW rows are outside this integration's configured input and remain unscored. A source must be chosen by the server operator, not a browser-supplied path. The current smoke evaluation uses only a previously explored NF-ToN-IoT-v3 prefix and cannot be called independent validation.
