# Network intelligence: implementation and operational boundaries

Implementation milestone, December 9, 2026. This is a tested progression from host telemetry to packet/flow ingestion and explainable findings. It is not a qualified live ML IDS or a claim of research novelty.

## Working components

The authenticated `network-events` API accepts version 1.0 type-specific observations. Packet metadata, closed flow segments, partial segments, signature matches and health have separate schemas. Existing socket ingestion mirrors observations into the network evidence store. Sensor identity comes from enrollment and a hashed private credential; source/interface/mode must match enrollment. Provenance is agent-declared, not hardware attestation.

`network/packets.py` parses classic PCAP into header metadata; `network/providers.py` supplies a TShark fields adapter for authorized live collection. Both normalize into `Packet` and use the same `FlowEngine`. They have different parsers: native-PCAP versus actual TShark extraction equivalence remains unverified until TShark is available. No payload bytes are transmitted or retained by the agent. Opening an existing PCAP necessarily reads its supplied bytes locally.

Flow identity is protocol plus unordered endpoint/port pair, scoped to one agent/interface. Direction is the first observed packet, not a verified client/server role. Counts include all observed packets; byte totals use declared IP lengths, including IP headers. Payload length is a header-derived count, not stream reassembly. Unknown counts stay null. Defaults are 1,024 active flows, 30-second idle, 120-second active, two-second allowed lateness and two-second FIN grace. RST closes immediately; both FIN directions close after grace. Active timeout, capacity eviction and capture-end exports are partial. The event-time watermark and explicit timer advance control expiry; EOF does not fabricate later idle time.

State is bounded: 8,192 recent packet identities, bounded expiration heap, 256 queued events, 32 pending network events, bounded timing histories and maximum file/packet limits. Older-than-watermark packets are counted and excluded from aggregation. Truncated/malformed/fragmented input is explicitly marked; unsupported headers do not become valid flow statistics. ICMP is grouped by IP pair/protocol without echo identifiers. IPv6 native extension parsing is limited; TShark extension-header semantic equivalence is not established. No IP reassembly, checksum validation, sequence/retransmission reconstruction, PCAPNG reader, TLS inspection or application protocol detection is claimed.

## Detection, assets and incidents

The pluggable detector interface currently has two functioning providers:

- `remote_ip_fanout` v1: at least 20 distinct observed remote IPs in a causal retained 60-second window. TCP SYN packets and eligible socket states are processed separately. History is capped at 2,048 observations; capping is reported. Benign parallel activity can trigger it. It is an experimental investigation cue, not attack confirmation.
- `suricata_eve` v1: an allowlisted adapter for documented EVE JSON alerts. Signature identity, category, endpoints, action and external priority are preserved. Payload and application metadata are excluded. The signature engine has not run locally; documented-schema fixtures validate ingestion only.

Qualified ML, shadow ML and anomaly providers are explicitly unavailable. Existing historical models cannot consume socket snapshots or the new exporter automatically.

Passive assets are scoped observed IP endpoints with bounded protocol/port evidence, not verified devices, owners or operating systems. Relationships describe observations rather than unique verified sessions. Detections deduplicate by provider/category/actor/source kind within 60 seconds; incidents group sensor/interface/category/actor within fixed five-minute buckets. Supporting IDs are retained with caps; detail responses list missing evidence after retention. Analyst reviews are assertions with reasons, not automatically released training labels.

Global retention caps: 50,000 network observations, 10,000 endpoints, 20,000 relationships, 10,000 detections and 10,000 incidents. Older socket-table storage retains its separate 50,000 cap. Local SQLite remains a single-API-process prototype, not a high-throughput production database.

## API and console

Operator bearer authentication is required for enrollment and investigation:

| Endpoint | Purpose |
|---|---|
| `POST /api/network-sensors` | Enroll explicit provider, interface, mode and authorized source |
| `POST /api/sensors/{id}/network-events` | Sensor-token ingestion; at most 64 observations and 128 KiB |
| `GET /api/network/capabilities` | Dependency availability, detector status and visibility limits |
| `GET /api/network/feature-compatibility` | Machine-readable exporter restrictions |
| `GET /api/network/summary?mode=live` | Type-separated counts and server receipt rates |
| `GET /api/network/observations`, `/detections`, `/assets`, `/incidents` | Scoped evidence views; same mode query |
| `GET /api/network/incidents/{id}` | Supporting detections/observations, missing retained IDs |
| `POST /api/network/incidents/{id}/review` | Reviewer, disposition and supporting reason |

The Network intelligence page defaults to live; offline PCAP and reference fixtures require explicit selection. Counts of packets and aggregate flows are distinct. Server receipt rate is not packet rate. No-alert states never imply a safe network. The older Live sensors page remains available.

## Historical compatibility

The compatibility matrix is generated by `network/compatibility.py`. CSE duration units can be converted but direction, byte accounting and timeout equivalence are unverified. NF additionally needs retransmission information that this exporter cannot supply. No historical profile is marked verified-compatible. Feature names, dimensions and unit conversion do not establish semantic equivalence. A paired reference capture through both exporters is required before any bridge.

## Capture setup: manual action required

The December 9 read-only Windows audit found no TShark, dumpcap, Npcap service, Suricata or Zeek; PktMon exists and the process is not administrator. Nothing was installed or elevated. Live socket collection works, but actual packet capture has not executed.

For Windows:

1. Download the signed installer from the [official Wireshark download page](https://www.wireshark.org/download.html).
2. Run it locally with the administrator permission needed to install Npcap. Select **TShark** and **Npcap**. Review the Npcap capture-access options; an administrator-only capture policy may require a separate authorized capture process. Do not run the whole API as administrator to work around permissions.
3. Open a new PowerShell. If TShark is not on PATH, use a session-local path: `$env:Path += ';C:\Program Files\Wireshark'`.
4. Run `tshark --version` and `tshark -D`; confirm the intended authorized interface is listed. This lists interfaces and does not start capture.
5. Start the local authenticated API using QUICKSTART. Enroll `provider=tshark_fields_v1`, `mode=live`, the exact interface selector and `authorized_source=true` through the operator API. Save the returned sensor credential privately in `AUTOSHIELD_SENSOR_TOKEN`.
6. Execute `python -m autoshield.packet_agent --server http://127.0.0.1:8000 --sensor-id SENSOR_UUID --interface INTERFACE_SELECTOR --seconds 10 --authorize-capture`. Capture only an interface you control. The fixed filter is IP/IPv6 and only allowlisted header fields leave TShark. Kernel capture drops remain unknown unless measured by a future supported reporting path.

The [official Windows installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html) documents TShark and the Npcap requirement. [Npcap's guide and licensing information](https://npcap.com/guide/) apply separately: this repository bundles neither Npcap nor TShark. Review redistribution terms before shipping an installer.

For Debian-family Linux/Pi, install the distribution's TShark package through its package manager, and follow the distribution's documented non-root capture procedure. [Wireshark's UNIX installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallUnixInstallBins.html) links the Debian permission instructions. Only the capture helper should receive required capabilities; the sensor and API should remain unprivileged. Check the actual ARM/OS package and Python/psutil availability on the device. These commands and performance have not been tested on a Pi.

PktMon is a potential Windows diagnostic/export alternative, but its ETL/conversion and privilege workflow would add a second extraction path. It is not the default provider and was not used for capture. Suricata is optional: follow its [official stable installation instructions](https://docs.suricata.io/en/suricata-8.0.3/install.html), independently validate rules, and integrate its [documented EVE alert output](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html). Zeek's [connection log](https://docs.zeek.org/en/v7.1.1/logs/conn.html) is a future metadata adapter, not a present dependency.

## Minimal edge bundle

`python tools/build_sensor_agent.py` creates a deterministic telemetry-only `.pyz` and checksum manifest. The target needs Python 3.10/3.11 and psutil, not NumPy/LightGBM/sklearn. Existing socket CLI remains the default; `python autoshield-agent.pyz packet --help` selects packet/flow collection. Actual live packet collection also requires separately installed TShark and capture permissions. Verify the checksum through a trusted channel; it is not a publisher signature. Remote transport requires verified HTTPS. No durable offline spool or automatic update is implemented.

## Training isolation and remaining performance gaps

Production searches run in an owned child process with separate BLAS thread limits and below-normal priority. A 100-ms sampled watchdog observes aggregate process-tree RSS, wall time and cancellation. Windows virtual-environment launchers can spawn another interpreter; both accounting and termination include descendants. Worker PID, creation time, host and command are checked before restart cleanup. Unverified orphans are reported rather than killed. This assumes one API process per database and trusted local users; it is not a hostile-code sandbox or an OS hard memory allocation cap. Sampling can overshoot budgets. Test-only inline execution is a server factory option, never an HTTP input.

The socket sender now promptly drains queued batches instead of waiting one second after each 64 records. Histories are bounded and collection/queue/serialization/HTTP/server times are reported separately where instrumented. HTTP timing includes server work. Pure transport, pure persistence, WebSocket and browser rendering latency are still unmeasured. No deadline guarantee is made.

See the accompanying milestone and JSON files for measured results, regressions and reproduction commands. Next acceptance gate: authorized live TShark capture, independent extractor parity, real Suricata validation, sustained load/reconnect testing, and actual Pi measurements.
