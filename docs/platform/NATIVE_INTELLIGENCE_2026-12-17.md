# Native detection reliability and intelligence integration — December 17, 2026

This milestone continues `1d47d79` on `codex/platform-foundation`. It improves bounded ingestion and connects the existing native development dataset to the actual AutoML application. It does **not** establish independent detection generalization, a new algorithm, live efficacy, or a qualified native model.

## Preservation and research decision

Native16 v1, Window12 v1, FlowEngine and the CTU mapping implementation are unchanged. The original frozen protocol, six packaged models and 34 measured fits remain unchanged. Historical CSE/NF evidence is preserved; all 601 overlapping ledger entries match. The 473,085 protected UNSW observations were not scored. February26 remains previously scored development, never a new independent test.

A new descriptive audit used **fit, selection and calibration only**, with the frozen fixed-tree artifact. Admitted NTP support is **1 / 0 / 0**, versus DNS **1,635 / 1,600 / 1,621**. Other publisher groups are retained individually; Amazon/Cloudfront labels are not silently reclassified as verified HTTPS. There is one exact feature vector shared by two opposite-label calibration rows, and none in fit/selection. This is evidence of limited service support and a specific representational ambiguity, not proof that labels are wrong or that NTP universally causes false alarms. No features, thresholds, labels or examples were removed or tuned.

![Development service coverage](images/native-service-coverage-development.png)

[Full service distributions and frozen-score summaries](native_service_development_audit_v1.json) include feature quantiles, family counts, empirical service FPR and exact-vector collisions. Service labels are diagnostic metadata, not new features. Source repeat/eligibility findings remain in the original session reports.

[Current study protocol v3](native_service_protocol_v3.json) was frozen before any new study fitting/scoring. Candidate development roles are Echo Feb23 fit, Feb24 selection and Feb25 calibration, selected by dates/metadata rather than performance. The first two captures are492.0/411.1MiB, exceeding the180MiB/session cap; only one unused Echo date fits. No demonstrably uninspected final capture is admitted. RaspberryPi Feb26 metadata was already inspected, so that source can support labeled development diagnostics but **cannot** be called untouched validation merely because Native16 has not scored it. The pre-execution v2 proposal and its hash are preserved; v3 corrects that blinding assumption before any experiment. Different-device PCAP extraction also remains unadmitted inside the4.67GiB compressed archive. The study is **BLOCKED BEFORE TRAINING**, with no downloads or fresh final scoring. Six fixed candidate fits, support gates, original targets, locks, exclusion rules and stopping conditions are preregistered. No broad search was substituted for valid data.

## Readiness, shutdown and measurement boundaries

The agent now waits for an announcement using a bounded30-second health-aware deadline, rejecting process exit immediately. Announcement is explicitly not proof of delivery. Owned loopback tools wait for the collector announcement and reference PCAP header, then send benign owned-port probes and verify metadata parsing before workload timing. Probe attempts/timestamps remain in reports and total captures; scenario/workload attempts exclude them. These checks verify collector delivery, not identical physical capture boundaries or pre-workload durable server commits.

A completed readiness trial observed both collectors after6.125s and packet delivery after0.438s. The old fixed5s wait could precede readiness. Reference header readiness still does not certify that every reference/agent packet matches.

A separate shutdown regression demonstrates why stopping the reader on a stop flag can abandon already-written stdout. Readers now drain finite stdout/stderr through EOF after owned process termination, with explicit reader-finished indicators and bounded joins/queues. The fixture verifies both buffered rows survive. This repairs a known read-side mechanism, **not** a proven explanation for every reference discrepancy or a lossless capture guarantee. Native/Window feature definitions and lateness limits remain unchanged.

## Bounded ingestion improvement

The previous192-entity transaction-local cache remains. A new lookup fetches at most64 batch observation identities in one query after authentication and acquisition of the write transaction. Accepted identities are added immediately, including in-batch duplicates. Source validation still runs on duplicates. Sequential event persistence/flushes, enrichment, findings, retention and transaction atomicity remain intact. Queue budgets remain collector256 / outbound320 / pending32. `AUTOSHIELD_BATCH_DEDUP=0` supports matched comparisons.

The off/on/on/off deterministic replay uses the same1,987 event sequence,32-event batches, fresh private databases and fixed detector settings. All four accept1,987 events, retain matching counts and produce equivalent causal findings/support. SELECT counts are **3,703 / 1,779 / 1,779 / 3,703**, while UPDATE4,251 and INSERT2,309 remain unchanged. Server totals are **8,090.97 / 6,388.73 / 6,191.95 / 6,883.02ms**. This is two measurements per condition, not statistical superiority or live throughput.

[Repeated deterministic comparison](ingestion_batch_dedup_comparison_v1.json) · [additional instrumented cost profile](ingestion_cost_breakdown_v1.json).

The separate cost profile measures7,463.03ms server time,5,289.67ms enrichment and328.05ms across63 commit/remaining-flush scopes. SQL execution totals are104.47ms SELECT /161.95ms UPDATE /125.52ms INSERT. Timers overlap and must not be added. Commit timing includes pending ORM flush and actual commit, not isolated fsync. Authentication, Pydantic and Python persistence are not independently attributed. Bulk persistence was not introduced: reordering/suppressing per-event enrichment could change causal findings; the measured smaller identity-lookup repair preserves that order.

![Separate deterministic and live scopes](images/native-reliability-ingestion.png)

## Actual live comparison and sustained monitoring

Four authorized benign loopback trials completed in off/on/on/off order. Startup and probe delivery passed in every trial. Background CPU before each was9.7/11.5/23.7/20.0%. Reference/agent packet counts were **1,979/1,977; 2,000/1,997; 1,979/1,977; 1,970/1,969**. All had zero collector and summary losses, complete exported-window delivery, empty shutdown queues and no missing retained incident evidence. Count differences of1–3 remain unresolved; kernel loss is unknown.

Server request p95 was **204.52 /136.50 /129.70 /159.49ms**. Raw-detail losses were **186 /211 /115 /119**: the new setting did **not** consistently improve losses. Variable background load, achieved traffic and readiness-probe counts prevent a broad causal throughput claim. These are intentionally benign fanout/burst controls, not attack detection experiments. [Live comparison](ingestion_readiness_dedup_v1_comparison.json).

The first new soak completed **600.017s workload**,5.023s maximum sample gap,11,518 parsed/aggregated packets,0 collector loss,0 summary loss,49 raw-detail losses and empty shutdown queues. Twenty injected503s recovered, with no proxy upstream/client errors; the concurrent NF job completed. Workload excludes startup/probes, and615.470s includes the bounded capture/shutdown tail. This predates the EOF-reader repair. [First soak](ingestion_readiness_soak_600s_v1.json).

The post-EOF-repair soak completed **600.021s workload**, with a **5.019s** maximum sample gap and timing continuity passed. It parsed 12,072 packets, recorded 0 collector drops, 0 summary losses and **189 raw-detail losses**, with 0 remaining outbound records. Both reader completion flags are True/True. [Post-repair soak](ingestion_pipe_drain_soak_600s_v1.json). No comparison to older raw-drop totals is presented as a causal improvement; kernel loss and reference synchronization remain unresolved.

## Native application integration

The existing authenticated laboratory now offers Native16 and the operator-approved manifest ID. No separate dashboard or arbitrary client filesystem paths were added. `AUTOSHIELD_NATIVE_DATA` must identify the server-allowlisted frozen dataset; partition hashes, schema, groups and chronology are audited. Window12/future adapters remain rejected. Native jobs cannot use the NF transformation or NF registry builder.

The existing process supervisor executes actual fixed-reference, random or MOPSO jobs, reports candidate progress and sampled process-tree resources, and supports cancellation. The native reference bank is logistic regression plus ExtraTrees; search uses bounded ExtraTrees and train-only top8–16 features. Complete frozen partitions are used; native data are not controlled by NF row sliders. Limits remain recall≥50%, FPR≤0.1%, model≤1.5MiB and batch inference≤5ms/row.

Selection evidence and the partial-AUC/size projection are visible in the application. Selection/model configurations are locked, separate-session calibration sets strict benign-maximum thresholds, and artifact/threshold hashes are saved before final scoring. Persisted native artifacts register through the native evidence adapter with explicit rejection reasons. Candidates never activate themselves. Registered search outputs remain **unqualified**.

The browser runs actual jobs over **previously scored development data**. These integration repeats do not establish new generalization or optimizer superiority. The original six artifacts and34-fit experiment remain the research reference. [Initial actual process-job report](native_application_job_v1.json), [sanitized integration-job ledger](native_application_jobs_ledger_v2.json), [browser results](native_browser_validation_v2.json).

![Actual approved-manifest native laboratory](images/native-automl-laboratory.png)

The final browser matrix passed four checks: native reference, MOPSO, random and actual cancellation. The cancelled worker stopped on `cancel_requested` before a fit, with its sampled resource/ownership evidence retained.

## Runtime path, shadow boundary and learning records

The offline API now times actual raw completed-flow transformation/validation, trusted artifact lookup/load, estimator preprocessing/inference, threshold decision and audit persistence/commit. Client measurements additionally cover JSON/ASGI/request validation and response construction, **not** real network/TLS delivery. Warm p95 client time was **32.325ms for one flow** and **24.344ms for32 flows** in the recorded run. This does not imply faster32-flow intrinsic inference; these are small host-dependent samples. Each request reloads the artifact; first initialized-app request and repeated process/filesystem-warm calls are separated, not called OS cold boot. Packet-to-flow construction is outside this timing scope. [Every sample/stage](native_end_to_end_timing_v1.json); an earlier pre-audit-extension measurement is retained separately.

Audit evidence now binds mode, model/hash, schema, threshold, aggregate scores, prediction count and unverified-feedback status. Training jobs, challenger candidates, selection/calibration locks and registry rollback interfaces provide a limited learning-loop foundation. Distribution shifts are not labeled accuracy degradation; predictions never become automatic training labels.

**Live shadow inference is not implemented/enabled.** Offline unqualified inference is complete; a separately bounded shadow feed/store, operator toggle and retention/provenance validation remain gates. No production alerts, incident escalation or automatic promotion were added.

## Hardware, security, tests and remaining acceptance gates

Suricata is absent in Ubuntu WSL (read-only check, uid1000); no privileged installation or live service was performed. [Exact operator installation/offline-rule procedure](SURICATA_OPERATOR_SETUP.md) remains the prerequisite. No fixture is claimed as genuine EVE engine execution or malicious detection, and signature outputs are not ML labels.

Physical Pi measurements remain pending. [Installation guide](INSTALL.md) and [device procedure](EDGE.md) cover hardware/OS discovery, MicroSD preservation, Wi-Fi where supported, host-key/certificate verification, private enrollment, least-privilege capture, service shutdown/reconnect, CPU/RAM/temperature/throttling and bounded telemetry. No card formatting, LAN visibility, Ethernet or cooling assumptions were made. Heavy training stays central.

The latest release Python run passed97 tests; frontend production build passed with the existing large-chunk warning. Native browser validation covers actual reference/random/MOPSO jobs, with cancellation verification recorded in the final browser result. Initial missing historical-QA configuration, selectors/accessibility, an ambiguous history-row selector and a Windows log-print encoding failure were preserved in QA reports. A new duplicate fixture initially mismatched envelope/data UUIDs and was corrected; it then passed with both baseline and optimized settings. These failures are not recast as successful first passes.

Trusted HTTPS, managed credential rotation, durable offline spool, broader service supervision, real signature-engine validation, physical hardware and independently validated native detection remain incomplete. Checksums are not signatures; bounded RAM queues are not durable storage. The prototype is not production-ready. Commit/CI status is reported with the release checkpoint.

## December18 release verification

The post-repair reference-backed loopback trial completed with 1948 reference packets versus 1947 parsed packets, 225 raw-detail losses and 0 summary losses. Both metadata/diagnostics readers finished. [Full accounting](ingestion_pipe_drain_reference_trial_v1.json). This is a separate short trial, not a matched causal comparison with yesterday’s runs.

The full local release suite passed97 tests in91.55s before the final completed-fit cancellation-accounting regression. Native job tests additionally cover cancellation arriving during a fit: completed evidence is retained before stopping, rather than losing its cost/count. The multi-day pause is not counted as active engineering.
