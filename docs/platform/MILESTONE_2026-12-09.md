# Network intelligence and process-isolated AutoML checkpoint

Work resumed from `a7bc48b` on `codex/platform-foundation`, across December 4 and December 9, 2026. The interruption is not counted as engineering time; no continuous 90–120-minute duration is claimed. Scope: a working, tested packet/flow-to-investigation foundation, preserving research constraints and historical implementations.

## Implemented

- Type-specific, versioned telemetry envelopes; authenticated provider/interface/mode enrollment and bounded ingestion. Existing socket functionality is preserved and mirrored into the network evidence store.
- Native classic-PCAP header parser, TShark fields provider and shared bounded bidirectional flow aggregation. No raw payload storage or historical ML bridge.
- Explicit machine-readable CSE/NF compatibility restrictions. No profile is verified-compatible; NF retransmission inputs are unavailable and other exporter semantics remain unverified.
- Functional causal remote-IP fanout heuristic, benign controls and positive reference controls. It reports investigation cues, not confirmed attacks.
- Allowlisted Suricata EVE alert ingestion validated with a documented-schema fixture. No local Suricata execution claimed.
- Passive scoped endpoints/relationships, detection deduplication, fixed-window incident correlation and underlying evidence inspection. Reviews remain analyst assertions, not training labels.
- Network intelligence console with live/offline/reference selection, observations, findings, assets, incidents, health and compatibility views.
- Process-isolated training with separate thread limits, lowered priority, process-tree RSS/CPU measurements, sampled runtime/memory watchdog, cancellation and identity-checked restart cleanup. No OS hard memory cap or arbitrary code sandbox is claimed.
- Prompt socket-queue draining and bounded queue/serialization/HTTP/server timing histories. Reproducible loopback concurrency runner and expanded telemetry-only edge bundle.

See [implementation, API and installation details](NETWORK_INTELLIGENCE.md), [capability tracker](ROADMAP.md), [remaining product work](PRODUCT_BACKLOG.md) and [Pi preparation](EDGE.md).

## Reference validation versus live evidence

Seven packet/flow tests cover classic-PCAP little/big endian, micro/nanosecond precision, bidirectional TCP, IPv6 UDP, flags, FIN/RST, idle/active expiry, truncation, late/duplicate packets and state bounds. Expected TCP totals are independently specified in `tests/packet_reference.py`: 4 forward/3 reverse packets, 165/120 IP bytes, 5/0 transport payload bytes, 600 ms duration. IPv6 UDP totals are 1/1 packets, 53/54 IP bytes and 5/6 payload bytes over 100 ms. These are constructed packet references, not captured attacks or independently executed TShark output.

The actual loopback HTTP fixture run delivered 10 packet records and two capture-end **partial** flow records, retained four observed endpoints, and recorded zero delivery/queue errors. The truncated TCP record remained metadata and was excluded from aggregation. Its original event timestamps do not fabricate a later timeout at EOF. Other unit tests explicitly advance the timer to verify closed FIN/idle flows.

Behavior controls produce no finding for repeated connections to one remote IP; 21 distinct-IP SYN fixture observations produce one deduplicated fanout finding and one incident with retained supporting evidence. The documented-schema EVE fixture produces an unverified signature finding and strips excluded payload/application fields. These validate logic and provenance, not precision/recall in a real network.

Actual **host socket** collection runs on authorized benign loopback connections concurrently with a four-candidate MOPSO job on permitted NF development data. No actual live packet capture, malicious traffic test, independent IDS validation or Pi test occurred.

## Performance evidence and failures

Three raw records are retained:

| Record | Important finding |
|---|---|
| `network_pipeline_smoke.json` | Initial actual HTTP/socket run; worker RSS/CPU are invalid for training because only the Windows venv launcher was observed. Other recorded timings remain observations of that run. |
| `network_pipeline_smoke_tree_corrected.json` | Correct process-tree accounting: 147.2 MiB sampled aggregate peak RSS, 2.52 s sampled CPU and 5.57 s worker wall time. Loaded socket run had 58 queue drops and 5,375.5 ms receipt p95. Baseline also had high latency (6,227.9 ms), so load effects cannot be isolated from this sequential pair. |
| `network_pipeline_smoke_prompt_drain.json` | Removed the fixed one-second sleep between queued 64-event batches. Results below; this is a later observational run, not a controlled causal comparison with the preceding record. |

Latest actual socket/HTTP check:

| Measurement | Baseline | Concurrent isolated MOPSO |
|---|---:|---:|
| Agent-accepted observations | 161 | 309 |
| Queue drops / delivery errors | 0 / 0 | 0 / 0 |
| Poll-start to server-receipt p95 | 316.9 ms | 1,483.6 ms |
| Queue-wait p95 | 191.7 ms | 1,232.0 ms |
| Serialization p95 | 0.121 ms | 0.307 ms |
| Agent HTTP RTT p95 | 73.5 ms | 489.7 ms |
| Server-processing p95 | 55.5 ms | 454.5 ms |
| Summary API RTT p95 | 38.5 ms | 55.0 ms |

Receipt latency is calculated from the newest retained queried observations: 161 baseline, 200 concurrent (API query limit), rather than every concurrent observation. The agent totals above cover all accepted observations. Same-host timestamps are used; this is not packet-arrival-to-alert latency. Socket observations include the monitoring/API connections themselves, and sequential conditions have different background socket populations. This is a functional concurrent-load check, not proof of an isolation speedup or a deadline guarantee.

Latest isolated training: four candidates completed; sampled process-tree peak RSS **156.9 MiB**, sampled CPU **4.97 s**, wall **7.05 s**. Detection-quality claims are unchanged. Fixture-agent RSS in the same integration runner was approximately 36.0 MiB, but this process also hosts the smoke orchestration; it is not a clean Pi or standalone-agent memory benchmark.

Pure transport and pure persistence latency, WebSocket delivery latency and browser render latency are unmeasured. The browser tests exercise functionality, not those timing stages. Server SQL/enrichment and queue backlog remain optimization targets. A fast inference kernel does not establish prompt alert delivery.

## Verification

- Full Python suite: **63 passed**, including real child-process training, cancellation with Windows interpreter descendants, untrusted envelope rejection, wrong-route credential rejection, mode isolation, reference accounting, historical inference and model qualification tests. Twelve existing matplotlib/pyparsing deprecation warnings remain.
- Browser suite: **6 passed** in 33.4 s, covering real MOPSO, socket enrollment, CSE replay, NF replay rejection, reference search and network provenance/compatibility.
- Production frontend build passes; approximately 819-kB minified main chunk still produces a bundle-size warning.
- GitHub Actions [passed on the core network commit](https://github.com/SriharshithaSadhu/AutoShield-AI/actions/runs/48230963469), including Linux unit tests and the frontend build. A final browser follow-up also explicitly enrolls a reference network source and a socket source, then verifies the legacy socket page excludes the network source after loading; source kinds are not relabeled as socket observations.
- Historical preservation check: 601 ledger entries unchanged across four ledgers (entries overlap). This is an identity check, not independent result validation. The 473,085 protected UNSW observations remain unscored.
- Deterministic telemetry-only v2 bundle: 17,326 bytes, SHA256 `f235469a867c7ffdeb7fb5bd0369df34ce8c18489b1ddd1c2518b4b1846dc7d1`. Default socket CLI and `packet --help` load without model imports; physical ARM/Pi execution remains pending.

Browser debugging found an ambiguous heading locator and an incorrect duplicated API prefix in the new view. Both were corrected; the successful full suite is reported above. An initial browser attempt after the session interruption failed because the development server was not running. These failures do not constitute detector evidence.

Reproduce from the repository with the project Python environment:

```text
python -m pytest tests -q
python tools/build_sensor_agent.py
python tools/audit_sensor_environment.py --output platform_state/network_environment.json
python tools/network_pipeline_smoke.py --search-data PATH_TO_PERMITTED_NF_DEVELOPMENT_CACHE --output platform_state/network_check.json
python tools/check_historical_preservation.py --research-root PATH_TO_RESEARCH_ROOT
```

`npm run build` and `npm run test:e2e` run from `frontend`. Browser tests require separately started loopback API/UI, a private `AUTOSHIELD_E2E_TOKEN`, and configured NF replay/search and CSE replay paths, as in QUICKSTART. Do not expose the development token/server publicly. The smoke tool starts and stops its own loopback API and preserves its private database/logs under `platform_state`; it is not an installer.

## Remaining gates and security boundaries

1. **Manual capture dependency setup:** December 9 audit still finds TShark/dumpcap/Npcap absent. Follow the official installation steps in NETWORK_INTELLIGENCE, select an authorized interface, then run a short actual capture. No privileged install or network/firewall change was attempted.
2. **Exporter parity:** obtain a common raw reference and verified historical exporter definitions. Byte accounting, direction and timeouts remain blockers; NF retransmissions are absent. Do not enable ML by matching column counts.
3. **Signature validation:** install/configure Suricata in an authorized lab and validate real EVE output/rules. The current adapter is fixture-tested only. Zeek remains a future option.
4. **Operational reliability:** repeated controlled load, reconnect/backpressure, durable encrypted spool, key rotation, stronger audit/retention policy and signed distribution remain open. The SQLite prototype and sender are not production-hardened. An absent recorded launcher cannot prove its descendants exited; restart cleanup reports `parent_exited_unverified` rather than killing unidentified processes or claiming success. Abrupt-launcher-death orphan tracking remains a limitation.
5. **Physical Pi:** inventory actual model/OS/architecture/RAM; install minimal dependencies, configure least-privilege capture and verified HTTPS, then measure CPU/RAM/thermal/drop/throughput/shutdown behavior. Desktop results are not substitutes.

Next recommended milestone: actual authorized packet capture plus extraction-reference parity and sustained monitored load. Keep historical-model live activation blocked. No new algorithmic novelty, independent generalization success, statistical safety guarantee or production readiness is established by this engineering milestone.
