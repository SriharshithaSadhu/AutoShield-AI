# Native label qualification and operational reliability — December 11, 2026

This milestone audits exactly one CTU-SME-11 session, strengthens shutdown/accounting, and exercises authorized local monitoring. Native16 and Window12 schema fingerprints remain unchanged. Historical CSE/NF artifacts and the protected 473,085 UNSW observations remain untouched. No native classifier was fitted, no protected observations were scored, and no algorithmic novelty or live ML accuracy is asserted.

## One bounded source audit

Source: CTU-SME-11, Echo device, February 26, 2023, selected by smallest available daily PCAP size before label inspection (31,757,444 bytes). The [publisher](https://zenodo.org/records/7958259) provides raw captures, expert-labeled Zeek connection logs and label configurations under CC BY 4.0. Its [README](https://zenodo.org/records/7958259/files/README.md?download=1) identifies those artifacts. Source connection labels remain publisher assertions, not independent proof of packet intent.

The local source archive's MD5 was rechecked against the published value: `311cbd100eeddf76c8056919fe35b0cb`. The selected PCAP SHA256 is `554d4323c8380b4487068ade64f388cbd9e8312e8293b8d62dde21fac7ca073f`. Connection-log and label-config SHA256 values match the preserved extraction manifest. [Complete aggregate audit](ctu_session_mapping.json), [versioned mapping contract](ctu_mapping_contract_v1.json), [implementation](../../tools/audit_ctu_native_session.py). Detailed memberships stay in ignored private storage; packet payloads and full source data are not redistributed.

| Packet observation outcome | Count |
|---|---:|
| Total source frames | 164,311 |
| Unique finite-duration tuple/interval match | 130,974 |
| Unique possible owner with missing duration; not verified | 8,141 |
| Unmatched | 24,939 |
| Ambiguous | 257 |
| Counter-verified benign connection membership | 38,803 |
| Counter-verified malicious connection membership | 9,388 |
| Unknown membership after all checks | 116,120 |

The first five outcomes partition source frames; the final three are a separate, stricter membership partition and must not be added to the first five. No Background label occurs in this selected source's TCP/UDP logs; background would remain unknown, not benign. Of 10,133 TCP/UDP source connections, 1,562 benign and 2,814 malicious connections pass the counter-verification checks. Another 866 non-TCP/UDP source records are outside this connection matcher. Counter-unverified reasons: 4,150 missing durations, 1,605 accounting/first-timestamp mismatches and two source missed-byte records.

Rules are fixed: exact bidirectional protocol/endpoints, one-microsecond interval tolerance, unique candidate, first-packet agreement, exact directional packet/IP-byte totals, unique source UID and zero reported missed bytes. A missing-duration record blocks confident ownership until the next same-tuple start; this is an exclusion rule, not a fabricated connection end. Repeated tuple groups (116), overlaps and ambiguities are retained. No grace-period sweep, clock offset or label-dependent feature change was used.

## Inspection and observability findings

There are 183 adjacent timestamp regressions. Of 5,949 source records with a first uniquely interval-matched packet, 5,930 start exactly at the published timestamp; the median delta is zero. This supports internal alignment, not an external clock certification. The extractor reports no late-packet losses on this source.

Representative inspected cases are saved in the audit. DNS connection `CM0Kg62ML9GpB1TPHb` reproduces directional counts `[2 packets,130 IP bytes,2 packets,320 IP bytes]`. Discovery connection `ClirPT2BwCV7FvelK9` reproduces `[2,80,0,0]`. Missing-duration discovery connection `CtU3gFuIoEivp0zNe` remains unverified. Ambiguous packet examples list both possible source UIDs; equal labels do not resolve ownership.

For CloudFront connection `CSICFY17oceLcXi9Xb`, strict interval matching observes `[40,5142,42,17544]` versus source totals `[44,5350,46,17776]`. A targeted inspection finds eight same-tuple ACK/FIN frames 0.245–21.086 ms after the reported duration end. This is evidence of a duration-boundary mismatch for that example, **not evidence that its benign label is wrong**. No expanded grace rule was adopted.

The raw source also contains **54,964 adjacent records with identical timestamps and identical captured bytes**. These are exact captured-frame repeats; they are not automatically identified as transport retransmissions. Their cause is unresolved. No records were deduplicated. Source counts and our representation both include them, so exact counter agreement does not by itself establish representative deployment traffic. Repeat membership counts are retained by class in the audit.

## Separate representation labels and training gate

![Conservative membership by observation unit](images/native-label-membership.png)

Native16: 14,508 native segments are exported; 12,360 have computable features. Only **1,524 benign and 1,549 malicious** segments satisfy the stricter whole-connection rule. Every actually aggregated packet must map to the same counter-verified source connection, directional totals and complete boundaries must agree, and the connection must correspond to one native segment. Split, merged, unknown, partial and quality-ineligible cases do not inherit labels. Native16 admission is unchanged.

Window12: 154,097 usable IP observations form 18,467 summaries. There are 4,948 entirely verified-benign windows, 2,326 entirely verified-malicious windows, 154 known mixed windows and 11,039 windows with unknown contributions. Feature admission additionally excludes three summaries. A verified-benign window requires every represented IP observation to have verified benign connection membership. Mixed activity is retained as mixed; any unknown/background membership prevents a verified binary label. Known malicious counts are not erased from unknown/mixed records. Window membership accounting reconciles every saved summary's packet count.

This is **mapping/extraction verification only**. No fit/selection/calibration/final-evaluation protocol with defensible session isolation has been established. The retained subset is selected by observability and connection completeness, so its class balance is not the source population's balance. No native dataset is admitted, and no native AutoML pilot is run merely to create a metric. Historical NF search adapters cannot accept these representations.

The original operating point remains recall at least 50%, FPR at most 0.1%, model size at most 1.5 MiB and batch inference p95 at most 5 ms/row. A statistical illustration shows the evidence limit: even all 1,524 mapped benign native segments with zero false alarms would have an approximately **0.196%** one-sided 95% IID binomial upper bound; achieving a 0.1% bound with zero errors requires 2,995 independent benign observations. These within-session rows are dependent. This is an illustration, not a new guarantee or a silently added acceptance rule.

The existing MOPSO/random adapter evaluates selection feasibility at threshold 0.5, then calibrates the locked winner separately. That feasibility does not transfer to the later threshold. New result metadata explicitly names both scopes; diagnostic recall/FPR must be assessed at the actual calibrated operating point, with independent qualification still required. The reference bank selects on selection partial AUC before separate calibration. No search decision, constraint or historical result was changed by this clarification. A future native pilot needs its own compatible evaluation adapter and frozen operating-point policy.

## Implemented reliability changes

Collector telemetry now separates stdout rows/bytes, parsing-plus-enqueue time, observed queue high-water mark, poll counts and residence time. Agent telemetry adds aggregation/packaging time and outbound high-water mark. Parser rejection, collector loss, flow eviction, window loss, outbound detail loss and summary loss remain different metrics. Kernel capture drops remain unknown.

A shutdown regression exposed already-parsed packets being stranded after aggregation finished. The producer now stops its owned capture and drains the bounded parsed queue **before** finalizing flow/window state, respecting the packet limit and reporting exclusions at that limit. This does not prove that an abruptly stopped capture process flushed every physical packet. A dedicated test reproduces the stranded-tail condition.

Immutable packet metadata is copied without recursive dataclass deep-copying. The output-equivalence regression passes. A 20,000-call single-record microbenchmark measured 621.967 ms before versus 52.654 ms after; that is not a claim of end-to-end throughput improvement. Queue capacities were not enlarged.

The detector policy now has a versioned identity/hash, unchanged thresholds, finding classes and explicit severity semantics. Informational fanout/burst observations, operational warnings and signature matches remain distinguishable. Existing findings and evidence groups are not suppressed; automatic incident grouping is explicitly unconfirmed and requires analyst evidence. No qualified ML provider was invented. The console adds native mapping/admission evidence within the existing Network intelligence view.

The typed benchmark contract fixes Window12 identity and records flow capacity, collector/outbound budgets, delivery policy and hardware/workload evidence hashes. It rejects an incompatible window hash or unsupported queue budget. This prepares measured configuration comparisons; it does not implement another optimizer.

## Preserved unsuccessful soak

The original target was 600 seconds. The saved trial contains 105 regular samples through 520.919 seconds, followed by a large unobserved interval; its final wall time is 1,105.707 seconds. It therefore does **not** establish continuous 10-minute reliability. The scheduling-gap cause was not independently established. The proxy logged an aborted client connection. Two parsed packets and 34 outbound records remained at shutdown; 751 raw-detail records were lost. [Raw failed run](operational_soak_600s.json), [explicit failure analysis](operational_soak_interruption_analysis.json).

The revised runner records a loaded implementation hash and checks sample continuity including the final interval. A retry and counterbalanced delivery measurements are reported below only after completion. All traffic is benign, on explicitly authorized Npcap loopback and owned test ports. No external targets are contacted.

## Completed retry soak

The retry completed **600.004 seconds of workload**, with 120 periodic samples and a maximum sample/end gap of 5.038 seconds. The full runner took 602.207 seconds including final evidence queries. Timing continuity passed. It used normal owned echo connections, bounded legitimate bursts, idle periods, a ten-second local delivery outage, one concurrent two-candidate NF reference job, and graceful shutdown. The reference job completed; it was an operational concurrency workload, not a native research experiment.

- 11,862 parsed packets; all 11,862 reach flow and window aggregation.
- Zero parser rejections, collector queue drops, window late/capacity losses, or known shutdown tail exclusions. Collector observed high-water mark: 96/256 slots.
- 981 raw-detail delivery drops; zero summary/window delivery drops. All 402 exported windows and 1,051 exported flow segments are retained. Raw packet details retained: 10,881.
- Twenty injected HTTP 503 responses during the outage; no proxy upstream failures or client disconnects. Delivery recovered. No pending outbound records or parsed collector packets remain at shutdown.
- 1,055 successful benign echo connections: 1.758 per elapsed workload second including idle periods. Maximum achieved complete-window SYN-without-ACK rate is 32/s, below the unchanged 50/s heuristic threshold. The planned burst target was not achieved; absence of a SYN-burst finding is not improved detection precision.
- Five operational pressure evidence groups, not confirmed security incidents. Window state peaks at three open buckets. Feature-computable counts: 873/1,051 retained flow segments and 401/402 windows. Feature availability is not model qualification.

Agent/workload sampled peak RSS: 41.03 MiB; after minute five, periodic agent RSS ranges 26.82–30.70 MiB. This is observed working-set behavior, not a proof of no memory leak. Capture-tree peak aggregate RSS is approximately 140.09 MiB. Agent/workload CPU delta is 84.02 seconds and capture-tree CPU about 3.55 seconds over the run. The agent process also hosts the local workload/proxy; the API and capture processes are separate. These are desktop, sampled, aggregate-process measurements, not unique physical RAM or Pi results.

A scope error was found and preserved: the original `api_rss_bytes` samples identify the Windows virtual-environment launcher, not its Python API worker. They are excluded from API-memory conclusions and the figure. The current runner prepares separate launcher and recursive worker-tree RSS sampling; that correction has not been retroactively represented as an actual API-memory measurement. The [exact measured runner snapshot](../../tools/checkpoints/operational_soak_measured_2026_12_11.py.txt) matches the saved loaded-source hash; see its [reproduction notes](../../tools/checkpoints/README.md).

Mean parsing-plus-enqueue time is 0.136 ms/packet and aggregation/packaging 0.103 ms/packet. Bounded recent samples report server request-processing p95 102.97 ms, HTTP round trip 135.59 ms and serialization 0.439 ms. Request and packet units differ: these are diagnostic signals, not a controlled causal attribution or a throughput ratio. All five sampled raw-loss increases (205, 192, 162, 208 and 214 records) align with the scheduled burst intervals. The counter remains 397 across the 235.44–250.48-second samples bracketing the outage. This corrects any inference that the outage caused these losses: the evidence points toward burst-time outbound/ingestion pressure in this run, not parser/collector loss. It does not isolate a cause or explain the older ten-packet collector overflow. Profile server ingestion and outbound scheduling rather than inflate buffers.

[Raw retry](operational_soak_retry_600s.json) · [scope corrections](operational_soak_retry_scope.json) · [reproducible runner](../../tools/operational_soak.py)

![Actual soak samples and reported losses](images/native-reliability-soak.png)

## Counterbalanced delivery trials

After the soak and owned QA servers stopped, four actual loopback trials ran sequentially: FIFO, priority, priority, FIFO. They share the same benign schedule (60 unpaced owned connections plus 12 seconds targeting 20/s), fixed threshold 50/s, flow cap 32, Window12 v1, collector capacity 256 and total outbound budget 320 plus 32 pending records. Hardware is unchanged. Achieved sustained counts vary from 192 to 194 connections per trial; all four bursts complete 60 connections. Background CPU also varies (20.1–43.8% before trials), so concurrent conditions are recorded rather than claimed perfectly controlled.

| Order / policy | Reference = parsed packets | Collector losses | Raw detail losses | Summary losses (including windows) | Windows retained/exported | Window-end → receipt p95 |
|---|---:|---:|---:|---:|---:|---:|
| 1 / FIFO | 1,987 | 0 | 149 | 26 | 15/17 | 5,203.0 ms |
| 2 / Priority | 1,970 | 0 | 283 | 0 | 17/17 | 2,400.3 ms |
| 3 / Priority | 1,976 | 0 | 73 | 0 | 18/18 | 2,294.6 ms |
| 4 / FIFO | 1,982 | 0 | 39 | 7 | 17/18 | 4,611.5 ms |

FIFO loses two window summaries in the first trial and one in the fourth; those are subsets of summary losses, not additional records to add twice. Priority preserves summaries in these two trials while raw-detail loss remains variable. All parsed queues and outbound pending buffers are empty at shutdown in every trial. Reference reader equivalence and observed packet counts agree; unknown kernel loss is not thereby zero.

Each trial produces the benign fanout finding, benign SYN-burst finding and operational pressure warning. The coalesced WebSocket/HTTP probe observes all final finding IDs, not a guaranteed browser-render deadline. FIFO trial 1 has eight missing retained supporting observations; the others have none for their recorded incident evidence. These are intentionally benign controls, not evidence of attack precision/recall. The unchanged rate threshold is reached by these unpaced bursts, unlike the slower soak bursts.

This is a repeatable engineering tradeoff, not a statistical superiority claim (two trials per policy, different achieved streams and varying background load). The two-second lateness policy is part of window receipt latency; **no one-second deadline is demonstrated**. [Comparison manifest and per-trial links](delivery_v4_comparison.json), [typed configurations](delivery_v4_configurations.json), [runner](../../tools/run_delivery_trials.py). All failed earlier trials remain available.

## Suricata, Pi and remaining production gates

Suricata and Zeek are still absent in Windows and the checked Ubuntu WSL instance (unprivileged UID 1000). No package or privileged service was installed. The existing adapter remains fixture-tested. [Exact operator installation/offline commands](PACKET_DATA_AUDIT.md#optional-real-suricata-validation-setup) are provided; real EVE execution requires that setup. A benign test signature would prove integration, not a malicious detection or a training label.

[Pi instructions](EDGE.md) now explicitly require preserving/backing up existing MicroSD contents and prohibit formatting without authorization. Initial telemetry requires actual model/architecture/Python/Wi-Fi discovery, least-privilege capture, SSH, private sensor credentials, verified HTTPS, thermal/throttling checks, bounded workloads and reconnect/shutdown validation. No whole-LAN Wi-Fi visibility or physical Pi measurements are claimed. Training stays central.

RAM queues are not a durable spool; checksum manifests are not signatures; sampled worker watchdogs are not hard OS limits. Remote TLS endpoint installation, managed credential rotation, production service supervision, durable buffering and physical ARM qualification remain open. Current software tests do not close those gates.

## Research decision

Stop this one-session data experiment at the mapping checkpoint. The next data milestone should audit explicitly chosen, disjoint sessions from the same documented source and freeze a feasible chronological evaluation protocol before model scoring. Do not expand to another dataset or launch native training on the current partial mapping. Operational work should prioritize measured outbound/server costs and longer reproducible monitoring; do not equate delivered summaries with security efficacy.

## Validation and reproducibility

Local checks: **85 Python tests passed** (12 dependency deprecation warnings), **six Playwright browser tests passed**, and the production frontend build passed with its existing large-chunk warning. Tests cover the stranded parsed tail, immutable metadata equivalence, negative/oversized untrusted counters, native mapping ambiguity, frozen Window12 identity and mode-separated admission UI. The light agent bundle opens its packet CLI in the separate psutil-only environment. This is not ARM execution. The preservation audit found all 601 overlapping historical ledger entries unchanged without loading/scoring protected observations. Git/CI status is reported with the final checkpoint.
