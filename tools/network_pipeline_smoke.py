"""Owned loopback HTTP integration: constructed PCAP plus real benign sockets.

Starts/stops its own API, runs a bounded training job concurrently with actual
host socket collection. No packet capture, attack traffic, protected data or Pi.
"""

from pathlib import Path
import argparse, datetime, json, os, secrets, socket, subprocess, sys, threading, time, urllib.request
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from packet_reference import write_pcap
from autoshield.packet_agent import run as run_packets
from autoshield.sensor_agent import run_agent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "docs/platform/network_pipeline_smoke.json",
    )
    parser.add_argument("--search-data", type=Path, required=True)
    args = parser.parse_args()
    private = ROOT / "platform_state" / ("network-smoke-" + secrets.token_hex(6))
    private.mkdir(parents=True)
    token = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = f"http://127.0.0.1:{port}"

    def api(path, body=None):
        req = urllib.request.Request(
            server + "/api/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    env = os.environ.copy()
    env.update(
        AUTOSHIELD_API_TOKEN=token,
        AUTOSHIELD_DATABASE_URL="sqlite:///" + str(private / "state.db"),
        AUTOSHIELD_SEARCH_DATA=str(args.search_data.resolve()),
        AUTOSHIELD_ARTIFACT_DIRECTORY=str(private / "artifacts"),
    )
    with (private / "server.log").open("wb") as log:
        child = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "autoshield.platform.api:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-access-log",
            ],
            env=env,
            cwd=ROOT,
            stdout=log,
            stderr=log,
        )
        try:
            deadline = time.monotonic() + 40
            while True:
                try:
                    api("network/summary")
                    break
                except OSError:
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(
                            "Owned API failed to start; inspect private log"
                        )
                    time.sleep(0.2)
            pcap = private / "constructed-reference.pcap"
            write_pcap(pcap)
            source = api(
                "network-sensors",
                {
                    "name": "Constructed PCAP integration fixture",
                    "interface": "fixture0",
                    "provider": "native_pcap_v1",
                    "mode": "reference_fixture",
                    "authorized_source": True,
                },
            )
            fixture = run_packets(
                server,
                source["id"],
                source["sensor_token"],
                "fixture0",
                pcap,
                "reference_fixture",
                15,
            )
            assert (
                fixture["accepted"] == 12 and fixture["remaining_events"] == 0
            ), fixture
            assert api("network/summary?mode=live")["retained_observation_counts"] == {}
            measurements = []
            # Two functional observations, not a randomized performance study.
            for loaded in [False, True]:
                source = api(
                    "sensors",
                    {
                        "name": "Benign loopback concurrency check",
                        "interface": "loopback",
                        "authorized_interface": True,
                    },
                )
                listener = socket.socket()
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                client = socket.create_connection(listener.getsockname())
                peer, _ = listener.accept()
                outcome = {}
                errors = []

                def collect():
                    try:
                        outcome.update(
                            run_agent(
                                server,
                                source["id"],
                                source["sensor_token"],
                                interface="loopback",
                                seconds=12,
                            )
                        )
                    except Exception as exc:
                        errors.append(type(exc).__name__)

                agent = threading.Thread(target=collect)
                agent.start()
                time.sleep(0.5)
                jid = None
                if loaded:
                    jid = api(
                        "searches",
                        {
                            "algorithm": "mopso",
                            "candidate_budget": 4,
                            "fit_rows": 1000,
                            "validation_rows": 500,
                            "runtime_budget_s": 120,
                        },
                    )["id"]
                timings = []
                states = []
                while agent.is_alive():
                    tick = time.perf_counter()
                    api("network/summary")
                    timings.append((time.perf_counter() - tick) * 1000)
                    if jid:
                        states.append(api("searches/" + jid)["job"]["state"])
                    time.sleep(0.25)
                agent.join()
                client.close()
                peer.close()
                listener.close()
                assert not errors, errors
                job = None
                if jid:
                    deadline = time.monotonic() + 125
                    while time.monotonic() < deadline:
                        job = api("searches/" + jid)["job"]
                        if job["state"] not in (
                            "queued",
                            "running",
                            "cancel_requested",
                        ):
                            break
                        time.sleep(0.2)
                    assert job["state"] == "completed", job
                observations = api("live-observations?limit=200")
                delays = []
                for row in observations:
                    if row["sensor_id"] == source["id"]:
                        a = datetime.datetime.fromisoformat(
                            row["received_at"].replace("Z", "+00:00")
                        )
                        b = datetime.datetime.fromisoformat(
                            row["observed_at"].replace("Z", "+00:00")
                        )
                        delays.append((a - b).total_seconds() * 1000)
                measurements.append(
                    {
                        "condition": "isolated_training" if loaded else "baseline",
                        "agent": outcome,
                        "api_summary_rtt_p95_ms": float(np.percentile(timings, 95)),
                        "observed_to_receipt_p95_ms": (
                            float(np.percentile(delays, 95)) if delays else None
                        ),
                        "delivered_socket_observations": len(delays),
                        "job_states_during_collection": sorted(set(states)),
                        "search_execution": (
                            job["result"].get("execution") if job else None
                        ),
                    }
                )
            result = {
                "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "fixture_agent": fixture,
                "reference_summary": api("network/summary?mode=reference_fixture"),
                "live_summary": api("network/summary?mode=live"),
                "concurrency": measurements,
                "scope": "Constructed packet fixture over actual loopback HTTP, plus actual benign host sockets. One sequential pair; not causal performance evidence, live packet capture, IDS accuracy or Pi evidence. Latency includes polling; browser/WebSocket and pure transport/persistence isolation unmeasured.",
            }
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2))
            print(json.dumps(result, indent=2))
        finally:
            child.terminate()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


if __name__ == "__main__":
    main()
