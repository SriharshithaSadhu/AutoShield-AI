# Multi-resolution observation milestone — December 10, 2026

## What works

The authenticated network pipeline now keeps packet intelligence, bounded causal window intelligence and completed-flow intelligence independently versioned. Window evidence continues to be generated when the flow table is full. This is a working observability improvement, **not evidence of improved ML attack detection**. Native16 v1 admission and its fingerprint remain unchanged. No native or window classifier was trained. The 473,085 protected UNSW observations remain unscored.

Implementation: [window engine](../../src/autoshield/network/windows.py), [packet agent](../../src/autoshield/packet_agent.py), [coverage accounting](../../src/autoshield/platform/coverage.py), [typed representations](../../src/autoshield/platform/representations.py), [behavior providers](../../src/autoshield/platform/network_intelligence.py), and the existing network console. New Coverage and Window profile views avoid additional top-level pages.

## Flow pressure: measured resource tradeoff

The same SHA256-identified 40,788-packet IoT-NID source was processed in separate owned workers at three capacities, with identical idle/active/reorder/FIN-grace settings. No termination or admission rule was changed. Observed segment durations are not necessarily complete connection lifetimes; the audit saves packet-weighted occupancy and per-relative-second arrivals/exports rather than inventing complete lifetimes.

| Flow cap | Capacity evictions | EOF partials | Sampled worker peak RSS | Runtime | Native16 eligible |
|---:|---:|---:|---:|---:|---:|
| 1,024 | 16,916 | 1,024 | 39.56 MiB | 1.358 s | 0 |
| 4,096 | 13,702 | 4,096 | 50.87 MiB | 1.397 s | 0 |
| 16,384 | 1,398 | 16,384 | 100.09 MiB | 1.195 s | 0 |

These are single desktop measurements, not significance tests. Larger capacity reduces evictions but does not repair label provenance or conservative feature eligibility. [Raw comparison](flow_pressure_comparison.json).

![Flow capacity and memory](images/multiresolution-flow-pressure.png)

With window intelligence enabled, every cap accounts for **40,711 usable IP observations**, rejects 77 records lacking required IP metadata, and generates **45 windows: 41 complete and four partial**. Twenty-four windows have computable Window12 vectors. The engine uses at most three open windows; no late or window-capacity losses occur in this source. All three caps yield the same window-feature digest `d8487a99ce9ff3c204b2fef26800d7e373e3e397f74378af3a70e5cc78541013`. Operational flow-eviction metadata is excluded from ML features. Flow-engine accounting separately excludes 150 unsupported observations; these denominators must not be conflated. [Hashed audit](flow_pressure_with_windows_hashed.json), [timed window audit](flow_pressure_with_windows.json).

## Window12 semantics

Profile `autoshield_window12_v1`, exporter `autoshield_window_v1`: UTC-epoch-aligned one-second nonempty windows, two-second event-time lateness, at most eight open buckets, exact distinct sets capped at 128 per source/destination/destination-port dimension, and at most 16 supporting packet IDs. Capped cardinalities are lower bounds; overflow counts are observations, not estimated unique counts. Capacity closures and EOF records remain partial, and late packets cannot rewrite exported windows. Capture-start censoring is explicit. An idle live collector advances its watermark; EOF does not fabricate future packets.

The twelve features are log packet rate, log declared-IP-byte rate, TCP/UDP fractions, SYN-without-ACK/ACK/FIN/RST fractions, log source/destination/destination-port diversity lower bounds, and a diversity-capped indicator. All are computed from observations available at closure. Endpoints, absolute timestamps, capture IDs, flow churn and eviction counts are investigation metadata rather than model inputs. Unknown TCP flags and incomplete windows prevent feature admission; a computable vector is not a qualified prediction.

The aggregate scope is one sensor/interface, **not a per-host behavioral guarantee**. SYN-without-ACK observations are not unique connection attempts. Packet sampling, segmentation, retransmission and missing telemetry can affect rates. No payload inspection or endpoint-role inference was introduced. A prefix-flow model was deferred to preserve a working bounded vertical slice.

## Functional detection and coverage

The existing packet fanout heuristic remains. A complete-window rate provider emits `observed_connection_attempt_burst` at the fixed configurable default of 50 SYN-without-ACK observations/s. A separate provider emits an **operational** flow-state-pressure warning when evictions occur. Neither is a verified attack label. All controlled workloads here were deliberately benign: ordinary echo traffic, legitimate parallel/fanout connections, a 60-connection burst and 12 seconds of sustained connections targeting 20/s. Independently recorded scenario intervals and source manifests are saved; achieved rates vary and are not relabeled as attacks.

The ordinary-echo control produced no finding in the saved trials. Each v3 pressure trial persisted three findings/incidents: benign fanout, benign burst and operational pressure. This demonstrates both functionality and **false-alarm potential**; it does not estimate broad precision or recall. Evidence links may explicitly report missing retained packet detail when delivery queues drop raw records.

Coverage reports retained packet/window/flow counts separately, feature-computability numerators and denominators, exclusion reasons, actual inference attempts (zero), model qualification (zero), provider availability, flow pressure and reported queue losses. No safety verdict is generated. Unknown kernel capture drops remain unknown. Collector loss, outbound detail loss and unavailable ML are distinct conditions. Mode-specific routing prevents Live, Offline and Fixture evidence from being pooled.

![Actual retained loopback coverage in the console](images/multiresolution-live-coverage.png)

## Actual bounded-load delivery trials

Only authorized Npcap loopback was captured, with strict owned TCP/UDP port filters and fixed benign payloads. Reference PCAPs, databases and credentials stay private. Both delivery policies use **320 outbound queue slots plus 32 pending records**; resolution priority reserves 16 window/health, 48 flow and 256 packet slots. Collector buffering is separately bounded. The live flow cap is deliberately 32 to exercise pressure. Each v3 agent run lasts about 29 seconds with a 12-second sustained workload; these are repeated short pressure trials, **not a long-duration soak**.

| v3 trial | Reference / parsed packets | Collector losses | Raw delivery losses | Summary delivery losses | Windows received/exported | Window-end → receipt p95 |
|---|---:|---:|---:|---:|---:|---:|
| FIFO 1 | 1,983 / 1,983 | 0 | 125 | 19 | 17/17 | 3,104.5 ms |
| FIFO 2 | 1,969 / 1,969 | 0 | 93 | 15 | 17/17 | 3,118.5 ms |
| Priority 1 | 1,976 / 1,976 | 0 | 169 | 0 | 18/18 | 2,296.2 ms |
| Priority 2 | 1,971 / 1,971 | **10** | 111 | 0 | 17/17 | 2,221.0 ms |

Priority 2 aggregates 1,961 packets after the collector loss; it is not a lossless result. All exported windows arrived, but this cannot recover unseen packets or establish physical capture completeness. Independent reference readers agree on the saved reference PCAPs. Separate simultaneous capture counts are evidence, not proof of zero kernel loss. Two trials per policy with variable achieved traffic do not establish statistical superiority.

![Delivery delays and lost detail](images/multiresolution-delivery-tradeoffs.png)

The two-second lateness setting is included in window receipt latency. **There is no one-second alert-delivery claim.** Packet-to-decision and window-boundary-to-decision are recorded separately. The authenticated coalesced WebSocket hint plus HTTP evidence client saw all final detection IDs in each v3 trial; it is not durable per-alert delivery or measured browser-render latency. Raw trial files contain individual client timings. Agent sampled peak RSS was 40.36–41.08 MiB, owned TShark/dumpcap tree aggregate RSS 137.32–137.62 MiB; CPU deltas were about 2.94–3.58 seconds for the orchestration/agent process and 0.66–0.86 seconds for capture over each run. Sampling is every 200 ms, includes lab orchestration/workload in the current process, excludes the API/reference capture, and is neither unique physical memory nor a Pi measurement.

Revisions and failures are preserved: the initial paced burst did not cross the fixed detector threshold; v2 FIFO had a 23-packet reference/parsed discrepancy with no reported parser/collector loss, whose cause remains unresolved. Sender waits were made backlog-aware; v3 also drains collector backlog without unconditional sleeps. These changes must not be described as a proven explanation for the v2 discrepancy. The v3 collector loss shows remaining saturation risk.

Raw trials: [FIFO 1](multiresolution_fifo_v3.json), [FIFO 2](multiresolution_fifo_v3_repeat.json), [priority 1](multiresolution_priority_v3.json), [priority 2](multiresolution_priority_v3_repeat.json). Reproduce locally using `tools/live_packet_smoke.py --help`; live execution requires `--authorize-loopback`, installed TShark/Npcap and explicit owned-interface permission. This is not authorization for external testing.

## AutoML, data and prior-art boundaries

Typed native declarations record exact extraction/configuration/schema hashes and separate fit, selection, calibration and evaluation identities. Metadata is not source verification: native searches return a clear rejection before queueing, and cannot silently use the NF adapter. Historical MOPSO/random/reference paths remain operational. There is **no native training result** and no qualified live classifier.

Select **only CTU-SME-11 as the next bounded labeled-source pilot**, subject to packet-membership, clock, boundary, ambiguity and disjoint-partition checks. Its publisher documents raw captures and expert-labeled Zeek flows; those labels cannot automatically be transferred to Native16 or windows, and background is not benign. Existing local IoT-NID stays unlabeled. See [source audit](PACKET_DATA_AUDIT.md). No additional broad download or model search was started.

Window aggregation and thresholding are established: [Zeek SumStats](https://docs.zeek.org/en/current/frameworks/sumstats.html) already defines observations, reducers, epochs and callbacks with bounded-key cautions. [Suricata resource configuration](https://docs.suricata.io/en/latest/configuration/suricata-yaml.html) already addresses flow/queue memory and overload. Our current contribution is an implemented, measured integration with explicit observation eligibility and losses; **algorithmic novelty and improved security efficacy are unproven**.

## Deployment, security and remaining gates

Suricata/Zeek are absent on Windows and the available unprivileged Ubuntu WSL instance. No privileged install or service was started. The adapter is fixture-tested, not genuine engine execution. [Exact optional setup](PACKET_DATA_AUDIT.md#optional-real-suricata-validation-setup) remains an operator prerequisite.

The rebuilt 25,841-byte telemetry bundle includes the pure-Python window engine and no ML dependencies. [Pi preparation](EDGE.md) covers headless Wi-Fi, SSH, HTTPS enrollment, bounded state and temperature/throttling; hardware execution is pending. No Ethernet/case/cooling is assumed. RAM queues are not a durable spool, distributions are checksummed but unsigned, worker limits are sampled watchdogs rather than verified hard OS limits, and Windows forced-stop orphan handling remains incomplete.

Validation: 79 Python tests pass, including causal closure/capacity bounds, typed HTTP validation, separate finding semantics, Native16 fingerprint preservation, rejected native-training requests and authenticated mode-specific refresh. Historical preservation checked 601 overlapping ledger entries with no change, without scoring observations. All six Playwright browser checks and the production frontend build pass after correcting a stale-response view-switching bug. The build retains its existing large-JavaScript-chunk warning. CI status is reported with the final checkpoint; desktop CLI success does not substitute for ARM execution.

Next milestone: audit one bounded CTU-SME-11 session for unambiguous observation-to-label membership and frozen chronological partitions, while addressing collector saturation and running a longer bounded telemetry soak. Native model training remains blocked until that mapping is verified. Physical Pi setup and optional Suricata installation require the actual device/operator environment. No further broad speculative feature or model campaign is justified by these tests.
