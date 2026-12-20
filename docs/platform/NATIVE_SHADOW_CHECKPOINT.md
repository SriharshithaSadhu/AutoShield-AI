# Native shadow execution checkpoint

Actual authorized Npcap loopback collection produced1834 parsed packets and persisted32 experimental predictions using the locked compliant model. There were237 attempted flow transformations:32 predictions and205 ineligible records;22 additional flow records exceeded the eight-slot per-request budget. Raw-detail loss138; summary loss0. See native_shadow_live_v1.json for source, model/threshold identities, timings, exclusions and shutdown accounting. This is unlabeled benign operational validation, not measured attack accuracy.

Shadow mode is disabled unless the server operator explicitly sets AUTOSHIELD_SHADOW_AUTHORIZED=1. The owned test accepts --authorize-shadow. It uses synchronous bounded processing, no extra inference queue, and retains at most1000 separate prediction/exclusion rows. It never produces production alerts, incidents, training labels or promotions. Counters are process-local and represent attempted work; transaction rollback and restart require care when interpreting them. The endpoint /api/native/shadow is authenticated. Production qualification remains C/D=false.

The first attempt failed before capture because model loading preceded registry lifespan startup. Lazy loading after initialization fixed that issue; the failed private log remains preserved. Six affected regression tests passed.

Reproduce: python tools/live_packet_smoke.py --authorize-loopback --authorize-shadow --workload-seconds 12 --flow-state-cap 32 --output NEW_REPORT.json (use spaces between option names and values).

Remaining: dedicated browser display, detailed serving/cold/concurrency benchmarks, stronger transactional coverage counters, fresh cross-device validation, full release suite/build/CI. Suricata and physical Pi execution remain prerequisites. No model retraining or final-evaluation rescoring occurred.
