"""Observe a real authorized loopback TCP connection through the local agent/API.

Not an attack test, packet capture or detector validation. Only aggregate
results are exported; tokens and individual socket observations stay private.
"""

from pathlib import Path
import argparse, datetime, json, os, socket, threading, time, urllib.request
import numpy as np
from autoshield.sensor_agent import run_agent, validate_server


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server", default="http://127.0.0.1:8000")
    p.add_argument("--seconds", type=int, default=10)
    p.add_argument("--agent-bundle", type=Path)
    p.add_argument("--agent-python", type=Path)
    a = p.parse_args()
    server = validate_server(a.server)
    if not server.startswith("http://127.0.0.1:"):
        p.error("This controlled test requires the local loopback server")
    token = os.environ.get("AUTOSHIELD_API_TOKEN")
    if not token:
        p.error("Set the local operator token in AUTOSHIELD_API_TOKEN")

    def api(path, body=None):
        r = urllib.request.Request(
            server + "/api/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(r, timeout=10) as response:
            return json.load(response)

    enrollment = api(
        "sensors",
        {
            "name": "Actual controlled loopback validation",
            "interface": "loopback",
            "authorized_interface": True,
        },
    )
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port))
    peer, _ = listener.accept()
    collecting_verified = threading.Event()
    monitor_stop = threading.Event()

    def monitor():
        while not monitor_stop.wait(0.5):
            try:
                sensor = next(x for x in api("sensors") if x["id"] == enrollment["id"])
                if (
                    sensor["online"]
                    and sensor["health"].get("collecting")
                    and sensor["health"].get("observed_events", 0) > 0
                    and api("overview")["sensor_state"] == "TELEMETRY ONLY"
                ):
                    collecting_verified.set()
                    return
            except (OSError, StopIteration):
                pass

    watcher = threading.Thread(target=monitor, daemon=True)
    watcher.start()
    try:
        # A real local application connection stays open during polling; no
        # external target, scanning, synthetic dataset or injected event rows.
        client.sendall(b"AutoShield authorized benign loopback validation")
        assert peer.recv(128).startswith(b"AutoShield")
        dependencies = None
        if a.agent_bundle:
            import subprocess, hashlib

            manifest = json.loads(
                a.agent_bundle.with_suffix(".manifest.json").read_text()
            )
            assert (
                hashlib.sha256(a.agent_bundle.read_bytes()).hexdigest()
                == manifest["sha256"]
            )
            env = {**os.environ, "AUTOSHIELD_SENSOR_TOKEN": enrollment["sensor_token"]}
            command = [
                str(a.agent_python or Path(__import__("sys").executable)),
                str(a.agent_bundle),
                "--server",
                server,
                "--sensor-id",
                enrollment["id"],
                "--interface",
                "loopback",
                "--seconds",
                str(a.seconds),
            ]
            completed = subprocess.run(
                command,
                env=env,
                capture_output=True,
                text=True,
                timeout=a.seconds + 20,
                check=True,
            )
            result = json.loads(completed.stdout)
            probe = subprocess.run(
                [
                    command[0],
                    "-c",
                    "import importlib.util,json;print(json.dumps({n:importlib.util.find_spec(n) is not None for n in ['psutil','numpy','lightgbm','sklearn']}))",
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
            dependencies = json.loads(probe.stdout)
        else:
            result = run_agent(
                server,
                enrollment["id"],
                enrollment["sensor_token"],
                "loopback",
                a.seconds,
            )
        events = [
            e
            for e in api("live-observations?limit=500")
            if e["sensor_id"] == enrollment["id"]
        ]
        matched = [
            e
            for e in events
            if e["data"]["remote_port"] == port
            and e["data"]["connection_state"] == "ESTABLISHED"
        ]
        assert (
            matched
        ), "Collector failed to observe independently opened real TCP connection"
        latency = [
            (
                datetime.datetime.fromisoformat(e["received_at"])
                - datetime.datetime.fromisoformat(e["observed_at"])
            ).total_seconds()
            * 1000
            for e in events
        ]
        assert result["accepted_events"] > 0
        assert (
            collecting_verified.is_set()
        ), "Online collecting/overview state was never verified"
        stopped = next(x for x in api("sensors") if x["id"] == enrollment["id"])
        assert stopped["health"]["collecting"] is False
        assert api("overview")["live_recall"] is None
        output = {
            "completed_at": datetime.datetime.now().astimezone().isoformat(),
            "agent": result,
            "agent_execution": (
                "checksum_verified_zipapp"
                if a.agent_bundle
                else "full_development_environment"
            ),
            "agent_dependency_probe": dependencies,
            "agent_bundle_sha256": manifest["sha256"] if a.agent_bundle else None,
            "observations_checked": len(events),
            "independent_loopback_connection_verified": True,
            "collecting_state_verified": True,
            "stopped_heartbeat_verified": True,
            "matching_established_observations": len(matched),
            "local_poll_start_to_server_receipt_p95_ms": float(
                np.quantile(latency, 0.95)
            ),
            "latency_scope": "Same-host wall-clock poll-start to server receipt, includes collection, queue and HTTP. Not packet-arrival or alert latency.",
            "scope": "Real OS socket-table observation and authenticated HTTP/SQL path on an authorized controlled loopback connection. No security attack or detector efficacy evaluated. No protected data accessed.",
        }
        root = Path(__file__).resolve().parents[1]
        (root / "docs/platform/live_sensor_smoke_results.json").write_text(
            json.dumps(output, indent=2), encoding="utf-8"
        )
        print(json.dumps(output, indent=2))
    finally:
        monitor_stop.set()
        watcher.join(timeout=2)
        client.close()
        peer.close()
        listener.close()
        api("sensors/" + enrollment["id"] + "/disable", {})


if __name__ == "__main__":
    main()
