# Unified research and product roadmap

Status vocabulary: **Not started -> In progress -> Implemented -> Integrated -> Tested -> Experimentally validated**. A passing software test does not promote a detector to experimental validation. Status is per capability, not a blanket label for the whole system.

| Capability | Current status | Acceptance evidence / next gate |
|---|---|---|
| Core completed-flow schema and causal runtime | Tested | Existing runtime tests; no future/same-time peers; bounded batches/state |
| Trusted frozen model loading | Tested | Hash verification and native inference API tests |
| Replay -> persistence -> API -> dashboard | Tested | Real CSV prefix smoke test, browser QA and contract tests |
| Authenticated HTTP/WebSocket | Tested | Missing/wrong token rejected; overview stream contract |
| Historical model registry and rejection reasons | Tested | Reads source JSON evidence; both promotions blocked |
| Feedback provenance and duplicate-review prevention | Tested | Existing event required; duplicate returns 409 |
| Persistent audit/restart behavior | Tested | Committed rows preserved; unfinished jobs interrupted |
| PostgreSQL + Docker deployment | Implemented | Compose/Docker configuration prepared; actual execution pending Docker availability |
| Literature registry / method comparison | In progress | Twelve reference entries; inaccessible full methods and code licenses remain unresolved |
| Bounded reference job service | Tested | Two fixed LightGBM configurations; separate chronological fit/selection/calibration/diagnostic data; persistent results/weights, cancellation and restart checks. Not full MOPSO/random search integration |
| Qualification and selection trade-off UI | In progress | Fixed-profile rejection and AUC/size nondominated candidate table integrated; configurable qualification and full Pareto plots remain pending |
| Statistical reliability module | Not started | Selection-aware assumptions and repeated/dependent data must be addressed |
| Live sensor / Zeek / PCAP-derived flow adapters | Not started | Explicit schemas/units/export timestamps; authorized local sensor verification |
| Health/drift module integration | Not started | Separate drift signals from verified performance; no confidence-as-accuracy |
| Active-learning queue policy | Not started | Uniform/balanced equal-budget controls before stronger sampling claims |
| Controlled adaptation and rollback | Not started | Qualified champion/challenger evidence, lifecycle tests and fair frozen/periodic/drift baselines |
| Explanation service | Not started | Real model contributions or deterministic rejection evidence; no invented prediction reasons |
| Pi resource validation | Not started | Actual device benchmark; desktop data remains labeled desktop |
| Protected final network evaluation | Not started | Frozen research protocol before opening protected observations |
| New algorithmic novelty | Not established | Current broad concepts overlap prior art; empirical ambiguity is advisory, not a future ceiling |

## Next milestones

1. Finish prototype acceptance: replay persistence, authenticated UI, event stream, audit and explicit missing-capability states. Keep all metrics source-linked.
2. Extend the tested bounded reference-job lifecycle only with a justified optimizer/evaluation contract. Do not launch a broad training campaign to populate a dashboard. Resource qualification and genuinely independent validation remain missing; current reference search detected only 10/1,176 attacks and remains rejected.
3. Complete full-method/license audits for the closest operating-point and lifecycle references. Independently implement only a clearly specified, justified subset; do not reproduce twelve architectures mechanically.
4. Add qualified lifecycle operations only after model evidence supports them. Evaluate against simpler fixed/scorer-only pipelines and keep detection quality separate from application correctness.
5. Resolve matching raw packet/Zeek/security-event provenance for current ToN anomalies. This remains necessary for stronger detection claims, even while engineering integration proceeds.

No application screen, completed checklist or architectural integration is itself evidence of superiority or publication novelty. Large new searches and additional datasets remain gated by a specific testable hypothesis and protected-split discipline.
