# Run live host telemetry

Start the existing backend/frontend using [QUICKSTART.md](QUICKSTART.md). A licensed replay dataset is **not** needed for socket telemetry. Keep the backend bound to loopback, use one API worker, and set your private operator token. In this workspace the existing interpreter is `D:\AutoML-MOO\.venv\Scripts\python.exe`; fresh installations can use the repository-local `.venv` shown in the quickstart.

1. Open **Live sensors**. Enter a sensor name and explicitly authorize loopback observation.
2. Click **Enroll loopback sensor**. Copy the sensor ID and the **one-time sensor token** privately. Enrollment does not start a collector or execute remote commands.
3. In another local terminal run:

```powershell
$env:AUTOSHIELD_SENSOR_TOKEN = 'YOUR_PRIVATE_SENSOR_TOKEN'
python -m autoshield.sensor_agent --server http://127.0.0.1:8000 --sensor-id YOUR_SENSOR_UUID --interface loopback
```

Stop with Ctrl+C. The agent sends a stopped heartbeat and attempts a bounded drain. Disable the credential in the UI when retiring a sensor. Losing a token requires new enrollment; automated token rotation is not implemented. The local prototype permits 32 enrolled identities.

Agent latency summaries use the most recent 256 acknowledged requests, keeping timing history bounded during continuous operation.

The UI displays actual heartbeat age, collecting/disconnected/stopped state, persisted socket observations, supported fields, queue/collection errors and RSS. A sensor that has never reported health shows unknown counters, not fabricated zeros. Live observations are stored separately from replay predictions, with observation and receipt timestamps. No live ML scores or attack labels are generated.

## Observation scope and privacy

This adapter polls OS TCP/UDP connection tables. Events represent a new socket/state change visible on that host, not complete connections or packet/flow throughput. The local endpoint is not necessarily the initiator. Listeners/unconnected UDP sockets have null remote endpoints. Short connections, transit traffic and other users' sockets may be missed depending on OS permissions. No packet payload, process name or PID is transmitted.

The OS API enumerates host connection metadata; the configured local-address/interface filter is applied before observations are queued or transmitted. This is not a kernel packet-capture filter.

Loopback is the default and the UI's only enrollment scope. The CLI supports a named local interface after explicit operator enrollment/authorization; the name is resolved on the agent host. This observes local host sockets, not a mirrored network segment. Remote agents require verified HTTPS; do not disable certificate verification or expose this prototype directly to the internet.

The historical CSE/NF input fields cannot be derived from socket snapshots. The compatibility API reports missing fields and blocks inference. Structural schema agreement alone never establishes exporter equivalence or live qualification.

## Reproduce the controlled test

With the local backend running and `AUTOSHIELD_API_TOKEN` set privately:

```powershell
python tools/live_sensor_smoke.py --seconds 10
```

This opens a real benign loopback TCP connection owned by the test, observes it through the actual agent/API, verifies it against the independently known socket, saves aggregate measurements and disables the test credential. It does not attack external systems, insert synthetic telemetry rows or evaluate IDS efficacy. Same-host poll-start-to-receipt latency is reported separately from HTTP round trip and collector poll cost. Packet-arrival/alert latency is unavailable.

## Capture dependency path

Current status (December 10): the historical absence statement below describes the initial discovery only. TShark 5.0.0 and Npcap 1.89 are now installed and authorized loopback capture is tested. Suricata and Zeek remain unavailable in Windows and the checked unprivileged Ubuntu WSL environment. No Wi-Fi/LAN capture is authorized by those loopback tests.

`python tools/audit_sensor_environment.py` performs read-only discovery. On this host, TShark/dumpcap, Npcap, Zeek and Suricata are absent. No driver was installed. For future authorized Windows packet capture, manually install official Wireshark/TShark and Npcap after reviewing the [TShark documentation](https://www.wireshark.org/docs/man-pages/tshark) and [Npcap guide/license conditions](https://npcap.com/guide/), then verify installation with `tshark --version` and `tshark -D`. Those commands inventory the tool/interfaces; do not start a capture on an unapproved interface.

On an authorized Linux lab sensor, Zeek is the next exporter to evaluate, not an already integrated dependency. Verify `zeek --version` and use its [official conn.log definitions](https://docs.zeek.org/en/v7.1.1/logs/conn.html). Byte layers, direction, timeout and duration semantics require packet-level reference checks before any historical model connection. Zeek metadata and later Suricata signatures must remain distinct evidence sources, not automatic ground-truth training labels.

The selected [psutil API](https://psutil.readthedocs.io/stable/) provides OS connection metadata and has a [BSD-3-Clause repository license](https://github.com/giampaolo/psutil). Npcap redistribution has separate licensing conditions; its installer is not bundled or redistributed here.
