# Unified research and product roadmap

Status vocabulary: **Not started -> In progress -> Implemented -> Integrated -> Tested -> Experimentally validated**. A passing software test does not promote a detector to experimental validation. Status is per capability, not a blanket label for the whole system.

| Capability | Current status | Acceptance evidence / next gate |
|---|---|---|
| Core completed-flow schema and causal runtime | Tested | Existing runtime tests; no future/same-time peers; bounded batches/state |
| Trusted frozen model loading | Tested | Hash verification and native inference API tests |
| Replay -> persistence -> API -> dashboard | Tested | Real CSV prefix smoke test, browser QA and contract tests |
| Authenticated HTTP/WebSocket | Tested | Missing/wrong token rejected; overview stream contract |
| Typed model evidence and profile qualification | Tested | Artifact/schema/threshold identity, provenance, confusion counts, uncertainty, target resources and full-app parity. CSE historical profile can qualify; all live profiles blocked |
| Controlled model activation and rollback | Tested | Explicit approval/reason, revision checks, transactional switch, archived previous version and per-job weight pinning; engineering-fixture tests, no automatic real-model promotion |
| Corrected CSE March 1 replay | Experimentally validated for historical application equivalence | All 2,191,401 historical evaluation scores match reconstruction; 92.335% recall, 0.0947682% pooled FPR, 2.32% worst chunk. Same capture only; not live/generalization validation |
| Feedback provenance and duplicate-review prevention | Tested | Existing event required; duplicate returns 409 |
| Persistent audit/restart behavior | Tested | Committed rows preserved; unfinished jobs interrupted |
| PostgreSQL + Docker deployment | Implemented | Compose/Docker configuration prepared; actual execution pending Docker availability |
| Literature registry / method comparison | In progress | Twelve reference entries; inaccessible full methods and code licenses remain unresolved |
| Bounded MOPSO / random / reference jobs | Tested | Existing MOPSO dynamics, matched unique budgets and shared proposals, train-only top-k, two families, HPO, persisted artifacts, six-objective archive and cooperative resource/cancellation checks; four small real-data jobs, all detection constraints fail |
| Qualification and search UI | Tested for current scope | Real algorithm/seed/budget/feature/family controls, constraints, candidate comparison and Pareto projection; no claimed optimizer superiority |
| Statistical reliability module | Not started | Selection-aware assumptions and repeated/dependent data must be addressed |
| Live host socket telemetry / agent | Tested on Windows | Actual controlled loopback observation -> authenticated HTTP -> SQL -> live UI; bounded queues/state/body/retention, health, retry and revocation; minimal psutil-only zipapp tested |
| Sensor/model compatibility | Tested | Actual model schema checked against available fields and observation semantics; all current live combinations rejected; structural match never implies verification |
| Packet metadata / bounded flow aggregation | Reference tested and integrated | Classic-PCAP fixtures, bidirectional TCP/IPv6 UDP, timeouts/truncation/state bounds; TShark provider implemented but actual capture blocked by missing TShark/Npcap. Historical exporter equivalence unverified |
| Behavioral and signature providers | Fixture tested and integrated | Causal fanout rule with benign controls; documented EVE-schema ingestion, not live Suricata execution or verified attack labels |
| Passive assets / incident evidence | Tested | Scoped endpoints/relationships, deduplication and supporting evidence API; no inferred OS/ownership or calibrated risk |
| Network intelligence console | Browser tested | Source-mode separation, feature compatibility and unavailable detectors visible; no live ML qualification |
| Isolated AutoML worker | Tested on Windows | Child process-tree RSS/CPU watchdog, cancellation, identity-checked cleanup; sampled budgets, not an OS memory sandbox. Concurrent socket benchmark saved with failures and improvement |
| Health/drift module integration | Not started | Separate drift signals from verified performance; no confidence-as-accuracy |
| Active-learning queue policy | Not started | Uniform/balanced equal-budget controls before stronger sampling claims |
| Autonomous adaptation | Not started | Controlled registry rollback implemented; automated retraining/switch decisions and fair adaptation comparisons remain separate pending work |
| Explanation service | Not started | Real model contributions or deterministic rejection evidence; no invented prediction reasons |
| Pi preparation / device validation | Preparation tested on desktop; Pi pending | Hardware discovery, minimal agent bundle and runtime smoke tools available; actual device and topology still needed |
| Protected final network evaluation | Not started | Frozen research protocol before opening protected observations |
| New algorithmic novelty | Not established | Current broad concepts overlap prior art; empirical ambiguity is advisory, not a future ceiling |

## Next milestones

1. Install/authorize TShark and capture on a controlled interface, then verify actual extraction against the existing packet references. Historical feature equivalence remains a separate gate. Establish trusted central TLS before remote enrollment.
2. Preserve the tested CSE/NF dual-scenario lifecycle slice. CSE historical desktop resource evidence is available; genuinely independent validation and live collector measurements remain missing. The reference search detected only 10/1,176 attacks and remains rejected.
3. Execute the prepared discovery/agent/runtime checks on the actual Pi when available, then address durable worker/spool, key rotation and operational safeguards in [the prioritized backlog](PRODUCT_BACKLOG.md).
4. Keep live activation blocked until qualification evidence supports it. Evaluate adaptation against simpler fixed/scorer-only pipelines and keep detection quality separate from application correctness.
5. Resolve matching raw packet/Zeek/security-event provenance for current ToN anomalies. This remains necessary for stronger detection claims, even while engineering integration proceeds.

No application screen, completed checklist or architectural integration is itself evidence of superiority or publication novelty. Large new searches and additional datasets remain gated by a specific testable hypothesis and protected-split discipline.
