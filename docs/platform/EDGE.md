# Edge and Raspberry Pi preparation

No Raspberry Pi measurement has been made. Model, RAM, OS, Python and network topology are deliberately discovered rather than assumed. The current Windows measurements are explicitly desktop records.

## Lightweight telemetry agent

On the central development machine:

```powershell
python tools/build_sensor_agent.py --output platform_state/autoshield-agent.pyz
```

This creates a small zipapp and a versioned SHA256 manifest from the socket and packet/flow telemetry modules. It includes no weights, credentials, Pydantic, NumPy, scikit-learn or LightGBM. Copy the two files through a trusted manual channel. Compare the received SHA256 with the trusted manifest (`Get-FileHash -Algorithm SHA256` on Windows or `sha256sum` on Linux). A checksum verifies bytes, not publisher identity; signed releases remain pending.

On the actual edge device, use a supported Python 3.10/3.11 virtual environment and install only psutil:

```bash
python3.11 -m venv agent-env
agent-env/bin/python -m pip install 'psutil>=5.9,<8'
agent-env/bin/python autoshield-agent.pyz --help
export AUTOSHIELD_SENSOR_TOKEN='YOUR_PRIVATE_SENSOR_TOKEN'
agent-env/bin/python autoshield-agent.pyz --server https://YOUR_TRUSTED_CENTRAL_SERVER --sensor-id YOUR_SENSOR_UUID --interface YOUR_AUTHORIZED_INTERFACE
```

Do not use an unverified certificate or substitute plaintext LAN transport. Establish the central TLS endpoint first. Interface names must come from the device inventory; do not assume `eth0`, `wlan0` or a mirrored network topology. Unprivileged Linux socket visibility can be incomplete. No privilege elevation, packet capture or driver installation happens automatically.

The bundle was actually exercised on Windows in a separate virtual environment containing psutil and no ML packages; it observed a real controlled TCP connection through authenticated ingestion. Linux/Pi execution still needs the device. The agent has bounded memory queues, retries and graceful shutdown reporting; it does not offer a durable offline spool, automatic model installation or remote command execution.

## Hardware and model runtime checks

```bash
python tools/edge_discovery.py --output platform_state/device-inventory.json
python tools/edge_runtime_smoke.py --model flow --output platform_state/device-runtime.json
```

Discovery reports device-tree model when present, CPU/architecture, RAM, OS/Python, storage, interfaces, package versions, CPU/RSS and available thermal/throttling information. Runtime smoke requires the full project's model dependencies and bundled hash-verified weights, not just the telemetry zipapp. It uses explicitly fabricated engineering benchmark records and reports native runtime/physical14 transformation costs; it is not a representative traffic benchmark, detection result or live compatibility certificate. A Linux build may need manually installed compiler/runtime dependencies; record failures rather than silently changing system Python or assuming an ARM wheel exists.

For real Pi evaluation, repeat actual authorized telemetry observation, inspect permission/visibility losses, measure polling, queueing, HTTP delivery, resource use, temperature/throttling and restart behavior. Only after exporter compatibility is independently verified should central or edge ML inference be considered. Edge inference and secure model distribution are architectural targets, not completed live capabilities.


The v2 bundle preserves the socket command and adds `python autoshield-agent.pyz packet --help`. Live packets require separately installed TShark and capture permissions. See [network setup](NETWORK_INTELLIGENCE.md). No ARM or physical Pi execution has been measured.
