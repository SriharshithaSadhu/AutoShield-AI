# AutoML-MOO and live telemetry milestone

## Implemented capabilities

- **Research:** real bounded MOPSO, uniform random search and the preserved two-configuration reference bank. Train-only mutual-information top-k feature selection, LightGBM/Extra Trees family selection, tree/depth/leaf/class-weight search, persisted candidate artifacts and six-objective Pareto fronts.
- **Live:** authenticated sensor enrollment, real host socket-state collection, bounded buffering/retry, heartbeats, resource/error counters, idempotent telemetry persistence, credential disablement and a dedicated live monitoring page.
- **Replay:** existing NF rejection and corrected-CSE historical profiles remain separate and unchanged. No sensor event enters a model or becomes a training label.
- **Edge:** a checksum-addressed telemetry-only Python zipapp and hardware/runtime discovery tools. The zipapp was tested in a separate psutil-only environment, without NumPy, scikit-learn or LightGBM.

Live mode currently provides **host socket telemetry, not a live intrusion detector**. It cannot observe all LAN/transit traffic, packet contents or complete exported flows. No current model is compatible or qualified for live inference.

## Actual optimizer integration

The application calls the existing `run_pareto_mopso` implementation. Swarm initialization, velocity updates, archive/crowding and personal-best behavior remain intact. Two backward-compatible extensions were necessary: a proposal observer for duplicate/cancellation accounting, and optional named normalized constraint-violation channels. Historical records without the new channels retain their original behavior. External research sources in `D:/AutoML-MOO` remain untouched.

The original six objectives maximize weighted/macro F1 and minimize top-label ECE, batch p95 latency per row, serialized size and fit time. Search feasibility additionally checks recall, FPR, model size and batch latency at a **selection threshold of 0.5**. Infeasible fronts include normalized violations of those four constraints. Batch per-row latency is not single-request latency; search feasibility is not deployment qualification.

Both optimizers use the same decoder, training/selection rows, seeds, first four proposals and unique-fit budget. MOPSO then moves its particles; random search continues uniform proposals. Failed fits consume budget and are recorded; duplicates do not trigger another fit. Wall/fit costs are recorded, not assumed equal. Limits are cooperative stage-boundary checks, not OS-enforced fit preemption. One server worker is required.

Winner selection is locked in SQL before separate benign calibration is opened. Only that winner is calibrated using the maximum benign score; later previously explored NF diagnostics cannot alter selection or threshold. Non-winners remain evaluation-pending and do not inherit the winner's threshold. Search artifacts enter the registry with incomplete/failed qualification evidence and cannot activate automatically.

## Small matched-budget integration results

Each job used 5,000 fitting rows, 2,000 selection rows, at most 5,000 separate benign calibration rows and 2,000 later diagnostic rows. Each evaluated **eight unique configurations**. These are functionality/development results, not an optimizer-comparison publication or independent validation.

| Optimizer | Seed | Diagnostic TP / attacks | FP / benign | Recall | FPR | Worst supported sample-block FPR |
|---|---:|---:|---:|---:|---:|---:|
| MOPSO | 42 | 45 / 1,176 | 7 / 824 | 3.8265% | 0.8495% | 10% |
| Random | 42 | 222 / 1,176 | 16 / 824 | 18.8776% | 1.9417% | 15% |
| MOPSO | 43 | 108 / 1,212 | 9 / 788 | 8.9109% | 1.1421% | 6% |
| Random | 43 | 352 / 1,212 | 19 / 788 | 29.0429% | 2.4112% | 12% |

**None meets 50% recall at 0.1% FPR.** Random search detects more attacks here while exceeding the false-positive cap. Two seeds and tiny budgets do not establish optimizer superiority. The original failed reference result and corrected-CSE result use their own protocols and are not interchangeable with this table.

The first real-cache run rejected the manifest because it contains 46 named exporter fields, whereas inference requires eleven raw inputs for the physical14 derivation. The adapter now validates unique named columns and the required subset, then uses the existing named transformation; it does not truncate or assume positional equivalence. A permutation/superset regression test verifies this mapping. The initial pre-generalized constraint experiment is preserved separately; the final record includes package versions, source/evaluator hashes, partitions, candidates, costs and negative diagnostics.

## Actual live validation

The read-only environment audit found no TShark/dumpcap, Zeek, Suricata or Npcap service. PktMon exists, but this process is not a Windows administrator. No privileged installation, packet capture, firewall or interface configuration change was made. A psutil socket-table adapter was therefore implemented and exercised on an independently opened, authorized loopback TCP connection.

[The final smoke record](live_sensor_smoke_results.json) includes actual polling, HTTP/SQL delivery, resource measurements, independent connection verification and a dependency probe. Earlier full-development-environment results remain in [a separate record](live_sensor_development_smoke.json). These are **telemetry measurements**, never attack detection, packet-arrival latency, collector-to-alert latency or Pi measurements.

The December 3 lightly loaded zipapp run acknowledged **39 actual socket-state observations across 21 polls**, with zero collection/queue/delivery errors, no remaining buffered events and verified online/stopped states. Agent RSS was **23,437,312 bytes** (~22.35 MiB), collector poll p95 **10.00 ms**, HTTP round-trip p95 **32.79 ms**, and same-host poll-start-to-receipt p95 **550.92 ms**. That record is preserved in [the pre-history-cap measurement](live_sensor_smoke_before_bounded_history.json). These values describe that controlled local workload, including management traffic, not a traffic-rate capacity test. The independently tested minimal environment contained psutil and no NumPy/LightGBM/sklearn.

[A separate real revocation test](sensor_revocation_results.json) verified that an actively collecting agent received HTTP 401 and stopped after credential disablement. This is authentication/shutdown behavior, not an alert-delivery guarantee. Invalid credentials or payload contracts now terminate the CLI with a nonzero exit rather than silently reporting success.

The server caps batches at 64 events and request bodies at 128 KiB. The default agent queue is 256 events, capped at 512, plus one pending batch; overflow is counted. Socket state is capped at 4,096 entries by default. Shutdown attempts a bounded final drain and reports leftovers/worker status. The server retains the latest 50,000 socket observations globally. Retry deduplication applies while event identities remain retained, not forever.

Sensors have distinct hashed tokens. Operator credentials cannot authenticate ingestion. Tokens are displayed once at enrollment and never included in public measurement files. Remote agent connections require HTTPS; plaintext is limited to loopback. Revocation stops future ingestion. Production rate limiting, credential rotation, multi-user authorization, durable queues and signed model distribution remain incomplete.

## Verification and remaining work

Portable tests cover optimizer execution, shared partitions, calibration separation, cancellation, duplicate proposal accounting, normalized FPR violations, memory stopping, artifact reloads, sensor auth/retry/restart, invalid-batch atomicity, body limits, offline queue bounds and compatibility rejection. Browser tests cover MOPSO/Pareto results, live management, historical CSE replay, NF rejection and the reference bank. See CI for the committed revision.

Local verification passed **50 portable Python tests** and **five browser tests**; the production frontend builds successfully. The existing large-bundle advisory remains a performance backlog item, not a build failure. Actual packet capture, remote TLS deployment, Linux/Pi execution and live IDS efficacy remain unverified.

## December 4 follow-up

Final review capped HTTP timing history at 256 acknowledged requests; the queue and collector state were already bounded. The updated zipapp is **4,941 bytes**, excluding Python/psutil, and its checksum is recorded with the fresh live test. Under concurrent browser activity and host memory pressure, it acknowledged **242 actual observations**, with no collection/queue/delivery errors or shutdown leftovers. RSS was **25,202,688 bytes** (~24.04 MiB); poll p95 **159.50 ms**, HTTP round-trip p95 **879.31 ms**, and poll-start-to-server-receipt p95 **2,420.50 ms**. This is a material latency limitation: no one-second live delivery guarantee is established. The current bundle also passed real revocation/shutdown validation, with **874.79 ms** revoke-to-exit in that specific run.

An initial cold/concurrent regression run hit three 30-second browser timeouts. The affected backend operations completed afterward (reference job ~49.79 seconds; CSE prefix replay ~18.18 seconds). After the competing build/unit work finished and the frontend warmed, all five browser cases passed in 34.2 seconds without changing their timeouts or success assertions. Fifty Python tests passed; on this loaded host the full run took ~242 seconds. These records are software acceptance evidence, not a responsiveness guarantee or an isolated throughput comparison.

The existing 473,085 protected UNSW observations remain unscored. Historical ledger checks pass. No new controller, dataset campaign, claimed algorithmic novelty, automatic live promotion or Pi performance claim was introduced.

**Next engineering gate:** obtain an authorized packet/flow exporter in an isolated lab, verify its exact features against reference packets, and evaluate model compatibility. Same names or units are insufficient. Establish central TLS/enrollment operations before remote deployment. Independent detection qualification remains a separate research gate.

- [Startup and enrollment](LIVE_SENSORS.md)
- [Feature compatibility audit](SENSOR_COMPATIBILITY.md)
- [Pi/edge preparation](EDGE.md)
- [Prioritized product backlog](PRODUCT_BACKLOG.md)
- [Complete optimizer records](optimizer_integration_results.json)
