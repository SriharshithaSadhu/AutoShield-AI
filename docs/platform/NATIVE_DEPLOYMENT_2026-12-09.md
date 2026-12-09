# Real loopback deployment and native detection foundation

Continuation of accepted commit `c72efc6`, December 9, 2026. No Wi-Fi, Ethernet or external target was captured or scanned. The owner explicitly authorized Npcap loopback. This checkpoint establishes operational packet evidence and a native feature contract, not a new IDS algorithm or improved generalization.

## Actual live execution

Windows has TShark **5.0.0** at `D:\Wireshark\tshark.exe` and running Npcap **1.89**. The process is not administrator; the authorized capture worked with the installed permissions. Registry-based discovery now handles non-PATH installations. All 21 requested TShark fields were available. The read-only audit now finds sibling dumpcap too and clearly distinguishes its probe from an actual capture.

`tools/live_packet_smoke.py --authorize-loopback --fanout-control` starts owned local TCP/UDP listeners, a private authenticated API, the live agent and a separately filtered reference capture. It sends ten TCP echoes and ten UDP echoes, each direction carrying 27 bytes, then connects to twenty additional owned listeners in 127.0.0.0/8. The private reference PCAP is restricted to those test protocols/ports. The normal metadata agent does not store payloads; only this explicitly controlled reference file contains the fixed benign payload. No PCAP, private database, token or per-flow training dataset is committed.

Repeated successful controls produced:

| Quantity | Observed |
|---|---:|
| Independent dumpcap reference packets | 207 |
| Live TShark parsed / aggregated packets | 207 / 207 |
| Persisted packet + flow observations | 229 |
| Completed / partial flow segments | 21 / 1 |
| Unsupported / late / reordered packets | 0 / 0 / 0 |
| Agent queue drops / delivery errors / parse errors | 0 / 0 / 0 |
| Passive loopback endpoints | 21 |
| Deduplicated behavioral findings / incidents | 1 / 1 |

The partial UDP segment remains partial at capture end; no future idle timeout is manufactured. Both capture readers shut down and agent queues drained. TShark exits with code 1 when deliberately terminated on Windows; the report separately records `stop_requested=true` and successful collector shutdown. Kernel capture drops are **unknown**, not zero; agreement on this small controlled trace does not prove general losslessness.

Ordinary repeated single-peer traffic produced no finding in the observed control prefix. Intentional **benign** fanout produced an informational fanout finding with unverified status. This demonstrates expected rule operation and also its false-alarm potential on legitimate parallel activity. It is not a confirmed attack or a broad precision/recall experiment. The initial peer plus twenty additional peers gives 21 observed distinct peers; the threshold remains 20. Supporting observations remain linked and repeated triggering packets do not create duplicate incidents.

The actual retained evidence was opened in the browser. [Live finding screenshot](images/live-native-detection.png) shows genuine loopback data, not fixtures. The console still blocks historical ML activation and never declares the network safe because no finding exists.

## Extraction verification and independent accounting

The native classic-PCAP parser and TShark's file reader process the **same** real trace. There were zero differences across timestamps, wire/stored/IP lengths, transport payload lengths, protocol, endpoints, ports and TCP flags. Both feeds through the same FlowEngine produce identical exported reference segments. Independently executed application exchanges predict **540 TCP payload bytes and 540 UDP payload bytes**, matching header-derived totals. See `independent_payload_accounting.json`.

This verifies the exercised IPv4 TCP/UDP loopback path. IPv6 remains covered by constructed references, not by this live control. Different capture providers/link types and encrypted/application interpretations are not established by this test. Nanosecond integer timestamp preservation is not a claim of nanosecond physical clock accuracy.

Live clocks can advance FIN/idle timers after the last packet. Offline EOF cannot do that without independent evidence of the observation end. Thus the parity check compares identical packet sequences **and identical timer/EOF semantics** through both offline readers; it does not assert that live timer-closed and EOF-partial records are interchangeable. Native16 defaults/configuration and these boundary conditions are recorded explicitly.

Actual execution exposed and corrected:

- TShark 5 boolean fields use `True`/`False`; the fixture's older `0`/`1` assumption rejected them. Both forms now parse, with a regression test.
- The original two-second warmup could produce a reference capture while live ingestion remained empty. That unsuccessful report is retained as `live_packet_validation.json`. Capture startup now waits for TShark's announcement and the smoke test rejects empty live ingestion; announcement alone is not evidence of delivered packets.
- Advancing a wall-clock timeout made ordinary buffered packets look reordered. Ordering now compares successive packet timestamps independently of the timer watermark; late-event rejection is preserved.
- Shutdown now makes a bounded final drain instead of trying only one network batch. CLI SIGTERM handlers are prepared for graceful Linux shutdown; Linux signal/device service operation remains unverified. Windows forced termination is not claimed to invoke Python cleanup handlers.

## Native16 v1

`network/native.py` is a shared deterministic transformation, exposed by `/api/network/native-profile` and the authenticated retained-flow `/api/network/native-features/{id}?sensor_id=...` endpoint. It computes **16 float64 values**: TCP/UDP indicators; log1p duration in milliseconds, directional packet/IP-byte counts and packet-length extrema; FIN/SYN/RST/ACK presence; reverse packet/byte fractions and log1p mean IP length. Absolute times, endpoint/port identities, capture identity, labels and schedule information are not features. Investigation metadata remains available separately.

The contract includes definitions, units, first-observed direction, grouping, timeouts, missing-value rules, supported protocols, extractor identity and schema hash. Admission is deliberately conservative: completed, unflagged TCP/UDP segments only. Partial and flagged records are preserved with explicit ineligibility reasons. ICMP metadata remains supported by the collector but is outside this initial ML representation. No missing required values are zero-imputed.

On the actual 22 live flow exports, **21 yield native features** and the partial segment is explicitly ineligible. No inference or label assignment occurs. This does not qualify arbitrary source configurations: the feature API states experimental derivation only, with source/extractor configuration and model qualification still required. CSE/NF restrictions remain unchanged.

`tools/prepare_native_flows.py` streams offline PCAP using the same Packet/FlowEngine/Native16 core. It writes all exported flows, eligibility reasons, nullable labels, explicit source partition, source/output checksums, exact extraction configuration, schema fingerprint, implementation hashes, quality counters and a reproducibility manifest. Incomplete/budget-exceeded extraction is marked unusable. EOF produces partial segments. It never invents labels or automatically chooses train/calibration/evaluation splits.

## Real-source pilot and data decision

The existing IoT-NID source `dos-synflooding-1-dec.pcap` was processed without fitting or scoring a model: **5,954,156 bytes**, verified SHA256 `b07d062a2f08da9730f98203f8183f21e3fcb722c9b1421a6e6602bd9c5b23c4`, **40,788 packets**, **17,946 exports**. There were **16,916 capacity evictions**, **1,024 EOF partials** and **6 RST closures**. All records have stored length smaller than advertised wire length; wire-minus-stored gaps were 44, 48, 52 or 25 bytes. 40,638 records still had usable flow headers, but strict Native16 quality/completion admission yielded **zero eligible rows**. No source records were silently deleted.

The publisher documents wireless-header removal. Retained pre-removal wire lengths are a plausible explanation for the pervasive length flag, not proof of lost IP payload. This needs an explicit source-accounting audit before any admission-rule revision; constraints were not relaxed to create a training result. The flow-state pressure is an independent deployment/coverage limitation. Full output remains private; the manifest and quantified audit are committed.

The [packet data audit](PACKET_DATA_AUDIT.md) records available raw captures, source terms, label provenance and blockers. No source currently passes this new native protocol's complete labeling/admission/split gates. Consequently **no native MOPSO/random pilot was launched**. Existing AutoML remains working and tested; attaching an incompatible 16-column dataset to the historical NF adapter would violate the contract.

### Follow-up: packet completeness versus admission coverage

An independent bounded Ethernet/IPv4 audit (`tools/audit_native_capture_lengths.py`) found **40,707/40,788 records contain the entire declared IP datagram**, despite all records advertising larger wire lengths. It verified **40,401 TCP checksums**, **44 UDP checksums** and **40,632 IP header checksums**. There are also **29 incomplete declared IP datagrams**, **215 invalid TCP checksums** and **104 invalid IP header checksums**; categories overlap and do not sum to the record total. Checksums establish limited byte consistency, not authenticity, correct attack labels or capture completeness. The exact cause of each wire-length gap is still unresolved, but wholesale missing-IP-data claims would contradict this evidence.

A read-only counterfactual removed only the `capture_truncated` flag from copies of prepared flow records. It could admit just **6/17,946 exports (0.0334%)**; the other **17,940 remain partial**. This is not permission to relax admission. Fixing only this quality flag would not make the pilot scientifically usable: completion/state-cap coverage and label mapping are independent blockers. Native16 v1, source captures, labels, model parameters and protected data are unchanged. The bounded audit and counterfactual are reproducible together:

```text
python tools/audit_native_capture_lengths.py --pcap SOURCE.pcap --flow-jsonl PRIVATE_NATIVE_OUTPUT/flows.jsonl --output platform_state/source_followup.json
```

See `native_source_followup.json` for the combined counts and scope. A constructed valid-checksum reference distinguishes missing IP bytes from a fully stored datagram with a larger original wire length; a second test ensures the counterfactual never admits partial records. This result argues against spending the next campaign on a metadata-only fix, and does not establish the cause of historical NF model failures.

## Complete accounting and performance

The prior dashboard query sampled only the latest 200 observations. `/api/sensors/{id}/benchmark-accounting?expected_accepted=N` now measures every retained observation for a dedicated benchmark sensor and compares it with the agent total. Retention gaps explicitly invalidate completeness. A 601-event test verifies it exceeds dashboard limits. Histories/retention remain bounded; the endpoint is not an unlimited event store.

Actual socket/HTTP concurrent check: **235/235 baseline** and **372/372 while four-candidate MOPSO ran**, zero gaps and queue drops. Same-host poll-start-to-receipt p95 was **620.6 ms** baseline and **1,087.2 ms** loaded. These are full retained run counts, not the prior sampled values; the sequential pair does not prove causal improvement.

On separate live fanout controls, threshold-triggering packet timestamp to first server decision was **745.5 ms** and **773.5 ms**. These are individual observations, not p95 guarantees; they exclude transaction commit, WebSocket and browser delivery and do not measure time from the first suspicious packet. The benchmark records queue, serialization, HTTP, server and combined detection/asset times. HTTP includes server work. A loaded browser check took **3,043 ms** from clicking Detections to showing already-persisted evidence, including automation/request/assertion overhead; it is neither pure rendering nor live alert latency.

Pure persistence/transport separation, network-alert WebSocket delivery, complete live packet-to-browser latency and sustained-load/drop bounds remain unmeasured. The current network view polls; the overview WebSocket is not an alert-delivery guarantee. No one-second deadline is claimed. Job Objects/Linux process-group hardening were reviewed as next lifecycle options but are **not implemented or verified**; the existing sampled process-tree watchdog and orphan limitations remain.

## Application, deployment and verification

The existing page now provides first-run dependency guidance, explicit interface selection, an authorization checkbox, private one-time credential enrollment and a local agent command. Enrollment never starts a remote command. Packet observations are collapsed for practical inspection, and Native profile is a subview, not an additional dashboard page. Sensitive credentials are not in screenshots. See [physical-device handoff](EDGE.md#physical-device-handoff) for Pi preparation.

Suricata is not installed on Windows or the available Ubuntu WSL instance; its status remains documented-schema adapter tested. No package or privileged service was installed. See the data/deployment audit for exact optional Linux setup. No physical Pi measurements were made. The telemetry-only bundle remains free of training/model dependencies and includes the pure-Python native contract; it is not an edge inference release.

Local verification: **70 Python tests pass** including the two source-audit follow-up tests, **6 browser tests pass**, production frontend build passes. Existing matplotlib deprecation and approximately 822-kB bundle warnings remain. Historical preservation confirms **601 overlapping ledger entries unchanged**. The **473,085 protected UNSW observations remain unscored**. Final CI status is reported with the pushed commit, not inferred from local results.

Reproduce with explicit authorization:

```text
python tools/live_packet_smoke.py --authorize-loopback --fanout-control
python tools/prepare_native_flows.py --pcap SOURCE.pcap --output NEW_PRIVATE_DIRECTORY --partition EXPLICIT_PARTITION --max-packets 100000
python tools/network_pipeline_smoke.py --search-data PERMITTED_NF_CACHE --output platform_state/full_accounting.json
python -m pytest tests -q
```

Reference PCs/files and capture credentials stay under ignored `platform_state`; source data is not redistributed. Loopback authorization does not authorize future Wi-Fi or LAN capture. Next highest-value gate: resolve native source header/label mapping and state-cap coverage on one bounded source, then freeze a legitimate four-part pilot before any model search. In parallel, validate the actual Pi and optional Linux Suricata engine when available. No improved live ML detection or publication novelty is claimed.
