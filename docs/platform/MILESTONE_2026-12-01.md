# Tested replay console and bounded reference-job milestone

This milestone integrates working application capabilities. It does **not** establish a stronger detector, a new optimizer, reliable live deployment or algorithmic novelty.

## Implemented and connected

- React/TypeScript console: overview, network replay, alert investigation/review, model registry, AutoML laboratory, research evidence, capability status and audit trail.
- Authenticated FastAPI HTTP/WebSocket interfaces and persistent SQL runs, predictions, feedback, audit events, reference jobs and candidate evidence.
- Native inference through the existing frozen runtime; source labels excluded from inference. Model manifest checks remain in force.
- A bounded two-configuration LightGBM job: shared feature representation and samples, selection-only partial AUC, winner recorded before separate calibration, then later development diagnostics. Hard limits prevent a browser from requesting arbitrary configurations or directories.
- Research weights saved locally with SHA256 identities. They are not loaded by the deployed-model registry; no automatic promotion exists.
- Cooperative cancellation, explicit interrupted/failed states, source cache hashes, environment versions, per-family diagnostics and visible rejection reasons.
- Bulk inserts, SQLite WAL, nonblocking WebSocket database snapshots and a browser guard against overlapping refreshes. Session locking clears cached views and invalidates outstanding refresh results.

## Actual reference-job result

The job fitted two configurations to the same 5,000 NF development observations and used 2,000 later selection observations. It selected the 64-tree candidate by standardized partial AUC, then smaller model size for ties. Threshold calibration used 5,000 separately sampled benign observations; the selected threshold was 0.9794893684.

| Candidate | Selection standardized partial AUC at max FPR 0.1% | Serialized size |
|---|---:|---:|
| 32 trees / 15 leaves | 0.723552 | 59,622 bytes |
| 64 trees / 31 leaves | 0.724753 | 221,734 bytes |

Both are nondominated on selection AUC versus size. This two-point comparison is not evidence that any optimizer is superior.

On the 2,000-observation later development diagnostic, the selected model detected **10/1,176 attacks (0.8503% recall)** and produced **0/824 benign false alarms**. It failed the 50% recall floor and remained **NO QUALIFIED CANDIDATE**. Zero observed false alarms in a small dependent sample do not establish the requested population FPR. The reported IID calibration formula is explicitly conditional and unverified for this traffic.

The four chronological cache partitions are disjoint by source row identities; calibration/diagnostic labels do not determine the selected candidate. However, the NF diagnostic period was explored in earlier work. It is **not independent validation**, and its small diagnostic subset cannot be directly compared with full-replay baseline totals as an improvement.

See [the machine-readable result](reference_search_smoke_results.json). No retuning was performed after this negative diagnostic.

## Storage/inference comparison

Three runs per persistence mode used the same frozen flow detector and first 10,000 development records, alternating mode order and creating fresh SQLite WAL databases. Predictions matched bit-for-bit across all six runs.

| Measurement: median across three runs | Row-wise ORM | Bulk insert |
|---|---:|---:|
| Complete offline replay wall time | 4,131.19 ms | 1,936.42 ms |
| Per-run p95 persistence-batch time | 216.69 ms | 45.46 ms |

The observed median wall reduction was approximately **53%**, on this host and workload. Background host load was not isolated, and inference times also varied. These are descriptive engineering measurements, not a universal speedup, throughput limit, Pi result or network-to-alert deadline. See [all measurements and scope](persistence_benchmark.json).

## Verification and failures

- **28 Python tests passed**, including native inference, authentication, duplicate review, partition isolation, saved-model prediction reproduction, cooperative cancellation and restart states.
- **Two Playwright browser tests passed**: real 10,000-flow replay/registry rejection, and bounded search/results without deployment approval.
- Frontend TypeScript/production build passed. The dependency audit reported no production-package advisories at the check time.
- The first browser attempt failed its replay deadline and the following search received a busy response. Storage/streaming/polling/log-output changes were implemented, then both tests passed. The exact contribution of each change to that initial failure was not separately isolated; only the persistence modes received a matched microbenchmark.
- Historical research ledgers were checked again; their 601 file entries across four ledgers remained hash-identical (entries can overlap). The frozen models, historical results and old core runtime/search code remain unchanged. Protected UNSW observations were not scored or tuned against.

## Remaining gaps and next gate

Docker/PostgreSQL execution is prepared but untested on this machine. Live collection, qualified model promotion/rollback, full optimizer-backed app jobs, robust population operating-point guarantees, production multi-user controls/migrations and actual Raspberry Pi measurements remain unfinished.

The next research gate is still trustworthy detection evidence: matching packet/Zeek/security-event provenance and a defensible independent evaluation protocol. The next engineering gate is a general candidate-evidence/qualification contract before exposing larger optimizer jobs or adaptation. The failed reference detector must not be promoted simply because its job completed successfully.
