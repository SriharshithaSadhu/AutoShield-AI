# Edge and Raspberry Pi preparation

## Board, power and microSD only

**Preserve the existing MicroSD first.** Identify its contents with the owner and make a verified backup where needed. Do not format, reimage or overwrite it without explicit authorization. The setup instructions below are preparation, not permission to flash a card.

Initial setup can be headless over Wi-Fi **if the actual Pi model has usable Wi-Fi**. Following [official setup guidance](https://www.raspberrypi.com/documentation/computers/getting-started.html), use Raspberry Pi Imager on the central computer to configure the correct board/OS, a unique hostname/user, Wi-Fi SSID/country and SSH public-key access before writing the intended microSD. Verify the selected physical card before writing; this repository does not flash storage. No Ethernet cable, monitor, case or cooling is assumed. A board without Wi-Fi needs an additional supported connection method.

Place the uncased board on a stable nonconductive surface. Discover its model/architecture/RAM and reachable address; verify the SSH host key through a trusted local setup. Use verified HTTPS for enrollment, keeping the operator credential central. Begin with a short low-rate telemetry-only workload and record both `vcgencmd measure_temp` and `vcgencmd get_throttled` when available, plus before/after timestamps and OS thermal readings. Stop an overheating or throttled trial and report it; do not run a long stress workload without cooling. Wi-Fi observes the host/interface's permitted traffic, not the whole LAN.

The window agent supports `--flow-state-cap`, `--delivery-policy` and explicit protocol-specific capture-port filters. Start conservatively and measure actual memory, drop counters and temperatures before raising capacity. Default priority delivery has 320 queue slots plus 32 pending records; bounded collector buffering is separate. Window profile v1 uses one-second windows and two-second lateness, so no one-second alert deadline is promised. Physical Pi throughput, thermal stability, capture permissions and shutdown remain unmeasured.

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

## Physical-device handoff

Two profiles remain distinct: **telemetry-only** is the first physical-device target; **edge inference** is blocked until a trained native model, source equivalence and device qualification exist. Training stays central. Native16's pure-Python feature contract in the bundle does not enable model inference.

1. Discover the actual device before choosing packages: `uname -m`, `cat /etc/os-release`, `python3 --version`, `free -m`, `ip -br address`. Record Pi model from `/proc/device-tree/model` and power/storage/network topology. Current agent CLI is tested on Python 3.10/3.11; other device Python versions require validation, not assumption.
2. On an appropriate Debian-family OS, the operator installs TShark using the distribution package manager and configures its documented non-root dumpcap permissions. Do not run the API as root or grant the entire Python process unrestricted capture privileges. Use `tshark --version` and `tshark -D` to verify the actual interface; install no heavy training dependencies on the sensor.
3. Create a supported Python virtual environment and install only psutil. Transfer the `.pyz` and SHA256 manifest over a trusted channel and verify bytes. Record the bundle/schema fingerprint. This is manual distribution, not a signed automatic-update system.
4. Enroll centrally using verified HTTPS. Save the per-sensor token in a user-readable-only environment file (`chmod 600`). Test certificate validation and server reachability. Do not send the operator token to the device or use remote plaintext HTTP.
5. Run a short authorized telemetry-only socket check first, then the packet command on the explicitly chosen interface and controlled ports. Loopback tests on Windows do not authorize capturing a Pi's LAN interface. Ordinary Wi-Fi visibility is host/interface-limited unless a separately designed authorized sensor topology provides more.
6. Measure sensor and TShark/dumpcap process-tree CPU/RSS, queue utilization, parsed/exported counts, errors and shutdown. Record temperatures via available `vcgencmd measure_temp` or `/sys/class/thermal/thermal_zone0/temp`; do not assume either exists. Measure power/thermal behavior on real hardware, not from desktop values.
7. Disconnect/reconnect the controlled server and account for received, duplicate, dropped and remaining events. Buffering is bounded **RAM only**, with no durable offline spool; events can be lost on saturation or restart. Revocation is terminal and should not be retried indefinitely.
8. Only after the foreground checks, configure a reviewed service with explicit interface/credential paths, a dedicated user, bounded restart attempts and graceful SIGTERM/stop timeout. The CLI has a Linux SIGTERM cleanup path, but its capture permissions, service behavior and forced-stop cases must be exercised on the device. No service is installed by this repository automatically.

Keep measured hardware, OS, runtime, capture configuration, resource/thermal data and exact observation workload in the device report. Physical ARM capture, service execution, durable buffering and edge-model qualification remain acceptance gates.
