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
| Bounded reference job service | Tested | Two fixed LightGBM configurations; separate chronological fit/selection/calibration/diagnostic data; persistent results/weights, cancellation and restart checks. Not full MOPSO/random search integration |
| Qualification and selection trade-off UI | In progress | Profile-scoped qualification, approval/history and reference candidate comparison integrated; configurable AutoML constraints and full Pareto plots pending |
| Statistical reliability module | Not started | Selection-aware assumptions and repeated/dependent data must be addressed |
| Live sensor / Zeek / PCAP-derived flow adapters | Not started | Explicit schemas/units/export timestamps; authorized local sensor verification |
| Health/drift module integration | Not started | Separate drift signals from verified performance; no confidence-as-accuracy |
| Active-learning queue policy | Not started | Uniform/balanced equal-budget controls before stronger sampling claims |
| Autonomous adaptation | Not started | Controlled registry rollback implemented; automated retraining/switch decisions and fair adaptation comparisons remain separate pending work |
| Explanation service | Not started | Real model contributions or deterministic rejection evidence; no invented prediction reasons |
| Pi resource validation | Not started | Actual device benchmark; desktop data remains labeled desktop |
| Protected final network evaluation | Not started | Frozen research protocol before opening protected observations |
| New algorithmic novelty | Not established | Current broad concepts overlap prior art; empirical ambiguity is advisory, not a future ceiling |

## Next milestones

1. Integrate the existing MOPSO and equal-budget random-search engines into bounded app jobs, with train-only feature selection, multiple classifier families, persisted Pareto evidence, explicit constraints and cancellation. Do not launch a broad training campaign.
2. Preserve the tested CSE/NF dual-scenario lifecycle slice. CSE historical desktop resource evidence is available; genuinely independent validation and live collector measurements remain missing. The reference search detected only 10/1,176 attacks and remains rejected.
3. Complete full-method/license audits for the closest operating-point and lifecycle references. Independently implement only a clearly specified, justified subset; do not reproduce twelve architectures mechanically.
4. Keep live activation blocked until qualification evidence supports it. Evaluate adaptation against simpler fixed/scorer-only pipelines and keep detection quality separate from application correctness.
5. Resolve matching raw packet/Zeek/security-event provenance for current ToN anomalies. This remains necessary for stronger detection claims, even while engineering integration proceeds.

No application screen, completed checklist or architectural integration is itself evidence of superiority or publication novelty. Large new searches and additional datasets remain gated by a specific testable hypothesis and protected-split discipline.
