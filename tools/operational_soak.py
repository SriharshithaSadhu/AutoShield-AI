"""Explicitly authorized bounded benign loopback soak; private DB, no payload log.

A local forwarding proxy injects a temporary HTTP 503 without interrupting the
capture process. Only an owned TCP port is captured. No LAN/external traffic.
"""

from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse, datetime, hashlib, json, os, secrets, socket, subprocess, sys, threading, time, urllib.request, urllib.error
import psutil
from autoshield.packet_agent import run

ROOT = Path(__file__).resolve().parents[1]
INTERFACE = r"\Device\NPF_Loopback"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    loaded_implementation_sha256 = hashlib.sha256(
        Path(__file__).read_bytes()
    ).hexdigest()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--authorize-loopback", action="store_true", required=True)
    p.add_argument("--seconds", type=int, default=600)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if not 60 <= a.seconds <= 900:
        p.error("Duration must be 60..900 seconds")
    private = ROOT / "platform_state" / ("soak-" + secrets.token_hex(6))
    private.mkdir(parents=True)
    apiport = free_port()
    token = secrets.token_urlsafe(32)
    origin = f"http://127.0.0.1:{apiport}"

    def api(path, body=None):
        req = urllib.request.Request(
            origin + "/api/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            return json.load(response)

    env = os.environ.copy()
    env.update(
        AUTOSHIELD_API_TOKEN=token,
        AUTOSHIELD_DATABASE_URL="sqlite:///" + str(private / "state.db"),
        AUTOSHIELD_ARTIFACT_DIRECTORY=str(private / "artifacts"),
        AUTOSHIELD_SEARCH_DATA="D:/AutoML-MOO/data/nf_ton_iot_v3/detection_foundation",
    )
    log = (private / "api.log").open("wb")
    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "autoshield.platform.api:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(apiport),
            "--no-access-log",
            "--log-level",
            "warning",
        ],
        cwd=ROOT,
        env=env,
        stdout=log,
        stderr=log,
    )
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    listener.settimeout(0.2)
    tcpport = listener.getsockname()[1]
    stop = threading.Event()
    outage = threading.Event()
    proxy_counts = {
        "requests": 0,
        "injected_503": 0,
        "upstream_errors": 0,
        "client_disconnects": 0,
    }

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if size > 131072:
                self.send_error(413)
                return
            body = self.rfile.read(size)
            proxy_counts["requests"] += 1
            if outage.is_set():
                proxy_counts["injected_503"] += 1
                self.send_error(503)
                return
            req = urllib.request.Request(
                origin + self.path,
                data=body,
                headers={
                    "X-Sensor-Token": self.headers.get("X-Sensor-Token", ""),
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as response:
                    data = response.read()
                    self.send_response(response.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                proxy_counts["client_disconnects"] += 1
            except (OSError, urllib.error.URLError):
                proxy_counts["upstream_errors"] += 1
                try:
                    self.send_error(502)
                except OSError:
                    proxy_counts["client_disconnects"] += 1

    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    def serve():
        while not stop.is_set():
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.recv(16)
                    peer.sendall(b"ok")
            except socket.timeout:
                continue
            except OSError:
                break

    responder = threading.Thread(target=serve, daemon=True)
    responder.start()
    result = {}
    errors = []
    samples = []
    scenarios = []
    attempts = success = 0
    job = None
    worker = None
    started = None
    capture_ready = threading.Event()
    provider_ref = []
    readiness = {}
    def observe_capture(provider):
        provider_ref.append(provider)
        capture_ready.set()
    try:
        for _ in range(80):
            try:
                api("network/summary")
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise RuntimeError("Owned API did not start")
        source = api(
            "network-sensors",
            {
                "name": "Authorized benign loopback soak",
                "interface": INTERFACE,
                "provider": "tshark_fields_v1",
                "mode": "live",
                "authorized_source": True,
            },
        )

        def collect():
            try:
                result.update(
                    run(
                        f"http://127.0.0.1:{proxy.server_port}",
                        source["id"],
                        source["sensor_token"],
                        INTERFACE,
                        seconds=a.seconds + 15,
                        capture_observer=observe_capture,
                        authorized=True,
                        max_packets=100000,
                        flow_state_cap=32,
                        capture_tcp_ports=[tcpport],
                    )
                )
            except Exception as exc:
                errors.append(type(exc).__name__ + ": " + str(exc))

        worker = threading.Thread(target=collect)
        worker.start()
        from autoshield.network.readiness import wait_for_condition
        readiness["collector_announcement_seconds"] = wait_for_condition(
            capture_ready.is_set, lambda: worker.is_alive() and not errors, timeout=35)
        probe_start = time.time_ns()
        probe_attempts = 0
        def delivered():
            nonlocal probe_attempts
            if provider_ref[0].health()["parsed_packets"] > 0:
                return True
            with socket.create_connection(("127.0.0.1", tcpport), timeout=1) as probe:
                probe.sendall(b"ready")
                if probe.recv(2) != b"ok":
                    raise RuntimeError("Readiness echo mismatch")
            probe_attempts += 1
            return False
        readiness["delivery_seconds"] = wait_for_condition(
            delivered, lambda: worker.is_alive() and not errors, timeout=10)
        readiness.update(probe_start_ns=probe_start, probe_end_ns=time.time_ns(),
                         probe_attempts=probe_attempts, packet_delivery_verified=True,
                         scope="Readiness probes retained in capture totals, excluded from measured workload attempts and timing; capture has 15s bounded tail allowance.")
        started = time.perf_counter()
        next_sample = 0
        next_connection = 0
        last_phase = None
        search_started = False
        while (elapsed := time.perf_counter() - started) < a.seconds:
            phase = int(elapsed) % 120
            kind = (
                "idle"
                if phase >= 80
                else "benign_burst" if 40 <= phase < 42 else "normal"
            )
            if kind != last_phase:
                scenarios.append({"elapsed_s": elapsed, "phase": kind})
                last_phase = kind
            interrupted = a.seconds * 0.4 <= elapsed < a.seconds * 0.4 + 10
            if interrupted:
                outage.set()
            else:
                outage.clear()
            if kind != "idle" and elapsed >= next_connection:
                attempts += 1
                try:
                    with socket.create_connection(
                        ("127.0.0.1", tcpport), timeout=1
                    ) as client:
                        client.sendall(b"benign")
                        assert client.recv(2) == b"ok"
                        success += 1
                except (OSError, AssertionError):
                    errors.append("owned_echo_failed")
                next_connection = elapsed + (1 / 60 if kind == "benign_burst" else 0.5)
            if not search_started and elapsed >= min(180, a.seconds * 0.3):
                search_started = True
                try:
                    job = api(
                        "searches",
                        {
                            "algorithm": "fixed_reference_bank",
                            "candidate_budget": 2,
                            "fit_rows": 500,
                            "validation_rows": 500,
                            "runtime_budget_s": 60,
                            "memory_budget_mib": 768,
                        },
                    )
                except OSError as exc:
                    errors.append("bounded_search_submission_failed:" + str(exc))
            if elapsed >= next_sample:
                sensors = api("sensors")
                sensor = next(d for d in sensors if d["id"] == source["id"])
                samples.append(
                    {
                        "elapsed_s": elapsed,
                        "process_rss_bytes": psutil.Process().memory_info().rss,
                        "api_launcher_rss_bytes": psutil.Process(server.pid)
                        .memory_info()
                        .rss,
                        "api_process_tree_rss_bytes": sum(
                            p.memory_info().rss
                            for p in [psutil.Process(server.pid)]
                            + psutil.Process(server.pid).children(recursive=True)
                            if p.is_running()
                        ),
                        "outage": interrupted,
                        "phase": kind,
                        "health": sensor.get("health", {}),
                    }
                )
                next_sample = elapsed + 5
            time.sleep(0.01)
        workload_stopped_s = time.perf_counter() - started
        outage.clear()
        worker.join(20)
        if worker.is_alive():
            raise RuntimeError("Agent failed bounded shutdown")
        coverage = api("network/coverage")
        summary = api("network/summary")
        detections = api("network/detections")
        incidents = api("network/incidents")
        if job:
            job = api("searches/" + job["id"])
        report = {
            "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "duration_target_s": a.seconds,
            "actual_workload_wall_s": time.perf_counter() - started,
            "workload_stopped_s": workload_stopped_s,
            "largest_sample_gap_including_end_s": max(
                [b["elapsed_s"] - a["elapsed_s"] for a, b in zip(samples, samples[1:])]
                + [workload_stopped_s - samples[-1]["elapsed_s"]]
                if samples
                else [workload_stopped_s]
            ),
            "visibility": "Authorized Npcap loopback, one owned TCP port only; no external traffic",
            "configuration": {
                "flow_cap": 32,
                "window_profile": "autoshield_window12_v1",
                "collector_capacity": 256,
                "outbound_slots": 320,
                "pending_slots": 32,
                "policy": "resolution_priority",
                "normal_target_connections_s": 2,
                "burst_target_connections_s": 60,
                "outage_duration_s": 10,
            },
            "agent": result,
            "connection_attempts": attempts,
            "successful_echoes": success,
            "achieved_connections_per_workload_second": success / a.seconds,
            "proxy": proxy_counts,
            "samples": samples,
            "scenarios": scenarios,
            "summary": summary,
            "coverage": coverage,
            "detection_categories": [d["category"] for d in detections],
            "incident_count": len(incidents),
            "concurrent_search": job,
            "errors": errors,
            "qualification": "Operational benign integration test only; no malicious accuracy, kernel loss or Pi claim",
            "implementation_sha256": loaded_implementation_sha256,
            "readiness": readiness,
        }
        report["timing_continuity_passed"] = (
            report["largest_sample_gap_including_end_s"] < 15
            and a.seconds <= workload_stopped_s <= a.seconds + 15
        )
        a.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            json.dumps(
                {
                    "output": str(a.output),
                    "seconds": report["actual_workload_wall_s"],
                    "parsed": result.get("collector", {}).get("parsed_packets"),
                    "errors": errors,
                }
            )
        )
    finally:
        outage.clear()
        stop.set()
        listener.close()
        responder.join(2)
        if worker and worker.is_alive():
            worker.join(15)
        proxy.shutdown()
        proxy.server_close()
        server.terminate()
        try:
            server.wait(5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(3)
        log.close()


if __name__ == "__main__":
    main()
