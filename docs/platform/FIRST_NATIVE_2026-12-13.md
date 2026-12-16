# First native models and ingestion engineering — December 13, 2026

**Outcome:** actual Native16 models, frozen disjoint-session evaluation, registered offline inference and a measured SQL optimization. **NO QUALIFIED CANDIDATE.** All native choices fail the original 0.1% FPR cap. Live ingestion under current host load remains unreliable; startup/capture discrepancies and losses are preserved, not averaged into a success claim.

Native16 v1, Window12 v1 and mapping contract v1 remain unchanged. No protected UNSW observation was scored. Historical CSE/NF evidence is preserved. No new feature representation, optimizer, controller or dashboard page was introduced.

## Data and protocol

The same CTU-SME-11 Echo source supplies four distinct capture days. Selection was recorded before model scores: earliest three locally available days for fitting/selection/calibration, latest previously mapping-audited day for evaluation. No downloads were needed. Each source is bounded at 180 MiB, with a 900-second extraction budget. Larger intervening captures were omitted for cost, not model performance. [Selection policy](native_sessions/selection_policy.json).

| Role / day | Frames | Verified benign / malicious packet memberships | Admitted benign / malicious Native16 segments |
|---|---:|---:|---:|
| Fit / Feb 20 | 340,534 | 20,537 / 4,529 | 2,279 / 1,233 |
| Selection / Feb 21 | 243,296 | 22,004 / 5,690 | 2,227 / 1,375 |
| Calibration / Feb 22 | 223,876 | 26,159 / 4,087 | 2,258 / 1,132 |
| Final / Feb 26 | 164,311 | 38,803 / 9,388 | 1,524 / 1,549 |

These are different units; packet memberships must not be added to segment counts. Per-session JSON reports retain source checksums, unknown/ambiguous memberships, feature eligibility, Window12 counts and exclusions: [Feb 20](native_sessions/2023-02-20.json), [Feb 21](native_sessions/2023-02-21.json), [Feb 22](native_sessions/2023-02-22.json), [Feb 26](native_sessions/2023-02-26.json). Same-device disjoint days are **not independent-network validation**. Feb 26 labels and mapping counts were already inspected in the earlier audit; it was never previously model-scored, not blind to source metadata.

The initial manifest was correctly rejected before fitting: local audit segment IDs collided across captures because their packet-index namespace was reused. Connection UIDs and time ranges were disjoint. Dataset row IDs now include source checksum plus local segment ID; the local ID is retained for traceability. No rows, labels or features were removed to pass this gate. [Preserved rejection](native_initial_admission_rejection.json).

The [protocol](native_protocol_v1.json) was frozen before fitting/scoring, SHA256 `c5b7332f3bf6b53e14355d115a649e3e65285afd9f2057468f18a045bc8d087a`. The [manifest](native_dataset_manifest_v1.json) hashes all four partitions. Dataset admission checks source/profile/protocol identity, file paths and hashes, dimensions, finite values, binary labels, observation identity and group/chronological separation. Raw packets, connection logs and labeled feature files stay private. The frozen one-session mapping implementation is archived separately; added multi-session exports do not alter matching tolerances or Native16 semantics.

The prediction target is the publisher's benign/malicious connection label on whole, counter-verified, feature-eligible native segments. Unknown/background, ambiguous, partial, merged/split or quality-ineligible observations remain excluded. Window12 eligibility was audited, but no Window12 model was fitted: the initial primary task is the more tightly defined whole-connection target.

![Eligible model subset versus all exported segments](images/first-native-coverage.png)

## Repeated-frame findings

Exact adjacent byte-and-timestamp repeat counts are 86,577 / 340,534 frames on Feb 20, 77,365 / 243,296 on Feb 21, 71,099 / 223,876 on Feb 22 and 54,964 / 164,311 on Feb 26. Runs have multiplicities up to eight. Protocol and verified-label membership distributions, repeated IP-byte totals and multiplicity conservation checks are saved in [repeat analysis](native_repeat_analysis.json).

The [publisher record](https://zenodo.org/records/7958259) and [README](https://zenodo.org/records/7958259/files/README.md?download=1) document raw tcpdump captures, labeled Zeek connections and label rules. Those selected documents do not explain the measured repeats. Their origin remains unresolved; identical captured records are not automatically called TCP retransmissions. The [Zeek connection-log documentation](https://docs.zeek.org/en/current/reference/logs/conn.html) also makes clear that connection/log semantics require field-level interpretation rather than assuming exporter equivalence.

No deduplication or alternative feature extraction was performed. Repeats can change packet/byte logs, directional ratios and window rates/fractions; identical copies add no new endpoint diversity. Removing repeated RST packets could also change segment boundaries. A modified extraction would require a distinct profile and fresh mapping. The current source artifacts therefore remain a significant limitation, not something hidden by high recall.

## Actual model experiment

The native-only adapter does not use the NF physical14 transform. All choices share the same protocol and partitions. The first 80% of fitting-day observations train the estimator and mutual-information ranking; its final 20% supplies only benign scores for the internal operating threshold used during selection. The later selection day evaluates candidates. After **all model choices are locked**, the separate calibration-day benign maximum sets each final threshold; final decisions use strict `score > threshold`. No final labels select thresholds or configurations.

Models: standardized logistic regression; fixed Extra Trees; random search; existing MOPSO. Random/MOPSO each use eight unique configurations at seeds 43 and 44. Both search the same tree/depth/feature-count/balancing ranges, use training-only feature selection and calibrated selection feasibility rather than threshold 0.5. The existing six-objective optimizer/dynamics are reused. Total: **34 actual fits**, including two baselines; one duplicate MOPSO proposal at seed 43 was recorded. Experiment wall time was 8.98 seconds on the measured desktop; actual fit times, selection evidence and costs are in the result records. The CLI's runtime budget is cooperative, not a hard OS sandbox.

| Model | TP / FN | FP / TN | Recall | FPR | F1 | Serialized bytes |
|---|---:|---:|---:|---:|---:|---:|
| Logistic baseline | 1511 / 38 | 10 / 1514 | 97.55% | 0.656% | 0.9844 | 1,386 |
| Fixed Extra Trees | 1513 / 36 | 5 / 1519 | 97.68% | 0.328% | 0.9866 | 18,515 |
| Random, seed 43 | 1520 / 29 | 5 / 1519 | 98.13% | 0.328% | 0.9889 | 10,538 |
| MOPSO, seed 43 | 1520 / 29 | 5 / 1519 | 98.13% | 0.328% | 0.9889 | 9,621 |
| Random, seed 44 | 1514 / 35 | 5 / 1519 | 97.74% | 0.328% | 0.9870 | 9,767 |
| MOPSO, seed 44 | 1518 / 31 | 5 / 1519 | 98.00% | 0.328% | 0.9883 | 14,248 |

![Native operating points and unchanged FPR cap](images/first-native-operating-point.png)

All choices pass the observed recall floor and model-size bound, but fail FPR. Worst supported ten-block FPR is 2.083% for logistic regression and 0.704% for the tree choices. Those are chronological sample blocks with sufficient benign support, not fixed-duration windows. The final admitted malicious class is **Discovery only**; these results do not establish broad attack-family generalization. All false positives are NTP-labeled benign traffic (10 logistic, five per tree choice). This is a post-evaluation diagnosis; no retraining or threshold change followed it. [Error families](native_error_families.json).

Warm batch inference p95 ranges 0.00060–0.00401 ms/row. Cached-array coercion timing is also recorded; it is essentially array handling, **not packet extraction or Native16 transformation latency**. Raw-flow transformation parity is separately tested. The validation process's observed RSS maximum is 200,093,696 bytes, including imports, model loads and API; it is not fitting peak, isolated service memory or Pi evidence. Original constraints remain recall ≥50%, FPR ≤0.1%, size ≤1.5 MiB, batch p95 ≤5 ms/row. Conditional IID confidence intervals are descriptive only; session dependence, repeated frames and limited benign support prevent population assurance. No MOPSO superiority is established.

[Complete results](native_first_experiment.json) include partial AUC, confusion counts, per-family results, fit costs, failures/duplicates, thresholds, artifact hashes and reload equivalence. They must not be compared directly with historical NF cross-dataset or CSE replay metrics, which use different populations and schemas.

## Runtime and product integration

The six actual artifacts total 64,075 bytes under [models/native](../../models/native/README.md). They register in the existing content-addressed registry with feature/schema, partition/protocol, threshold, model version and unqualified evidence. Default startup makes the experimental evidence visible; no model is activated. Artifact bytes and registered thresholds are checked on reload.

Authenticated `POST /api/native/offline-inference` accepts at most 32 typed completed-flow records, applies the actual Native16 transform and returns version-bound experimental predictions. Live mode, partial/quality-ineligible inputs and incompatible versions are rejected. Payloads are bounded. Successful attempts are audited separately by mode; live coverage remains zero qualified inference. **192 actual raw-flow ASGI predictions** across the six artifacts matched direct runtime scores; complete artifact reload scores also matched the frozen 3,073-row final subset. [Validation](native_runtime_validation.json).

Native AutoML currently runs through the frozen-manifest CLI adapter. The existing browser `/api/searches` path remains historical NF-only and rejects native jobs; it is not advertised as a native job scheduler. There is no live/shadow inference, automatic promotion or qualified production alert. Window12 model training remains unimplemented in this first primary-representation pilot.

## Ingestion profile and repair

An identical saved benign 1,987-packet capture was sent in 32-event batches through the real authenticated ASGI/SQL path. Before: 7,329 SELECTs, 4,367 UPDATEs, 2,309 INSERTs and 12.04 seconds summed server time; enrichment accounted for 8.46 seconds. A bounded transaction-local strong-reference cache avoids repeated weak-identity-map lookups of endpoints/relationships. After: 3,703 SELECTs, 4,251 UPDATEs, the same 2,309 INSERTs and 8.02 seconds summed server time; enrichment 4.91 seconds. No queue capacity or detector threshold changed.

![Measured SQL replay pair](images/ingestion-sql-profile.png)

This is one matching saved-trace replay pair, not a statistically established live speedup. The regression compares cache off/on asset counts, relationship counts, causal findings/support and deduplication; SQL query count falls without altering evidence. Authentication, per-event persistence, transaction boundaries, retention and source-mode checks remain. The cache is bounded at 192 entities within the request transaction, with no cross-request state. [Before](ingestion_profile_before.json), [after](ingestion_profile_after.json), [profiler](../../tools/profile_network_ingestion.py). Request versus per-event timings remain distinct; auth/validation/commit residuals are not falsely identified as pure network transport.

The optimized 600-second soak completed 600.007 seconds of workload with a 5.055-second maximum sample gap, 11,465 parsed/aggregated packets, zero collector drops, zero summary losses, 429 raw-detail losses and empty shutdown queues. Twenty injected HTTP 503 responses recovered; the two-candidate concurrent NF reference job completed. API worker-tree RSS is now actually sampled: maximum aggregate 241,946,624 bytes, not the Windows launcher alone. Agent/workload sampled peak RSS is 45,318,144 bytes and capture-tree aggregate 152,719,360 bytes. CPU deltas are 88.72 and 4.06 seconds respectively. These scopes are process aggregates, not unique physical RAM, hard limits or Pi measurements. [Soak](ingestion_optimized_soak_600s.json).

The older soak had 981 detail drops, but also different achieved traffic (11,862 packets / 1,055 echo connections versus 11,465 / 1,038). Thus 981→429 is descriptive evidence, **not a causal percentage improvement**. Ten-minute observations do not prove absence of a memory leak. Kernel capture drops remain unknown.

## Preserved operational failures and limits

New counterbalanced off/on/on/off live comparisons were attempted twice. Several trials failed API or TShark startup, with background CPU as high as 100%. Completed trials also showed reference/parsed discrepancies, summary losses and substantially different achieved traffic. They cannot support a clean causal throughput claim. [Initial comparison](ingestion_controlled_comparison.json), [retry comparison](ingestion_retry_comparison.json), [startup failures](ingestion_startup_failures.json). No unsuccessful trial was replaced with a successful number.

One retry parsed 1,640 packets but summarized only 1,634 because six were declared late. Inspection found wall-clock watermark advancement after an active batch could overtake known queued packets. Wall-clock advancement is now restricted to idle polls with empty queues; packet event time still advances the engines during active traffic. The two-second lateness rule and both feature contracts remain unchanged. A regression reproduces the queued-old-packet case. This repair is separate from the cache comparison and was not included in the earlier optimized soak.

The final short smoke after that repair retained all 1,775 parsed packets in windows, with no window-lateness loss, but the reference saw 1,794 packets. It still lost 552 raw details and 15 summaries. That is an unresolved observation/delivery problem, not a lossless result. [Final smoke](ingestion_final_smoke.json). Readiness coordination, capture discrepancies and load resilience require further work before stronger operational claims.

## Release, security and next action

[Installation and capability guide](INSTALL.md) separates local use, central server and remote sensor dependencies. Pi deployment remains telemetry-first with real model/OS/Wi-Fi discovery, MicroSD preservation, secure SSH/HTTPS, least-privilege capture and temperature/throttling monitoring. No device formatting, privileged package installation or whole-LAN visibility was assumed.

Suricata is still not installed. The operator must explicitly approve/install it in WSL with live service capture disabled before genuine offline EVE validation can proceed; [setup instructions](PACKET_DATA_AUDIT.md#optional-real-suricata-validation-setup) are provided. No fixture output is called real Suricata execution. Remote trusted HTTPS, managed credential rotation, durable spool, signed distribution and full production supervision remain gates.

Next highest-value work: reliable collector/workload readiness and ingestion under bounded load, plus a newly preregistered native operating-point study with benign-service coverage and a fresh held-out session/device. Do not tune on the now-scored Feb 26 results or expand features to manufacture compliance. No publication novelty, live security efficacy or production readiness is claimed from this milestone.

## Validation checkpoint

All 89 Python tests passed (12 dependency deprecation warnings); the final affected-scope run also passed 11 tests after offline-inference auditing was added. The frontend build passed with its existing large-chunk warning. All six browser checks passed on rerun with bounded host-QA limits (180-second test, 120-second job wait and 15-second UI expectation); these waits are not service latency claims. Initial job/lock timeouts and a subsequent test-selector encoding/config-edit failure are preserved in [QA notes](native_browser_initial_failures.json), rather than reported as a clean first pass.

The preservation check found all 601 overlapping historical ledger entries unchanged, without scoring protected data. The measured model/source identities and package versions are recorded in [training provenance](native_training_provenance.json). Checksum-bound protocol, manifest, session-audit and selection-lock files preserve their measured bytes across checkout. Source packets and labeled arrays remain private. Git/CI status is reported with the final checkpoint.
