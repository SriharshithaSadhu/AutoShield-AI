"""Explicitly authorized loopback-only capture, HTTP ingestion and parser parity.

Only owned test ports enter capture. The reference PCAP remains private and may
contain the fixed benign test payload; it is never committed or used as labels.
"""

from pathlib import Path
import argparse, datetime, hashlib, json, os, re, secrets, socket, subprocess, sys, threading, time, urllib.request
from autoshield.network.providers import tshark_binary
from autoshield.network.packets import TSHARK_FIELDS, read_pcap, parse_tshark_fields
from autoshield.network.flows import FlowEngine
from autoshield.packet_agent import run

ROOT = Path(__file__).resolve().parents[1]
INTERFACE = r"\Device\NPF_Loopback"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--authorize-loopback", action="store_true", required=True)
    p.add_argument("--authorize-shadow", action="store_true")
    p.add_argument(
        "--workload-seconds",
        type=int,
        default=0,
        help="0..60 seconds of owned benign connection workload plus one 60-connection burst",
    )
    p.add_argument("--flow-state-cap", type=int, default=1024)
    p.add_argument(
        "--delivery-policy",
        choices=["fifo", "resolution_priority"],
        default="resolution_priority",
    )
    p.add_argument(
        "--fanout-control",
        action="store_true",
        help="Owned listeners on 20 loopback IPs only; benign intentional fanout, not attacks",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=ROOT / "docs/platform/live_packet_validation.json",
    )
    args = p.parse_args()
    if not 0 <= args.workload_seconds <= 60 or not 1 <= args.flow_state_cap <= 16384:
        p.error("Invalid bounded workload/state settings")
    binary = tshark_binary()
    if not binary:
        raise RuntimeError("Install TShark before this explicitly authorized test")
    private = ROOT / "platform_state" / ("live-packet-" + secrets.token_hex(6))
    private.mkdir(parents=True)
    token = secrets.token_urlsafe(32)
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(1)
    tcp.settimeout(5)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(5)
    listeners = []
    if args.fanout_control:
        chosen = 0
        for number in range(2, 22):
            listener = socket.socket()
            listener.bind(("127.0.0." + str(number), chosen))
            listener.listen(1)
            listener.settimeout(3)
            chosen = listener.getsockname()[1]
            listeners.append(listener)
    ports = [tcp.getsockname()[1], udp.getsockname()[1]] + (
        [chosen] if listeners else []
    )
    burst = None
    burst_stop = threading.Event()
    burst_thread = None
    burst_errors = []
    scenario_events = []
    if args.workload_seconds:
        burst = socket.socket()
        burst.bind(("127.0.0.1", 0))
        burst.listen(128)
        burst.settimeout(0.2)
        ports.append(burst.getsockname()[1])

        def serve_burst():
            while not burst_stop.is_set():
                try:
                    peer, _ = burst.accept()
                    peer.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        burst_thread = threading.Thread(target=serve_burst)
        burst_thread.start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        apiport = s.getsockname()[1]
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
        with urllib.request.urlopen(req, timeout=10) as response:
            return json.load(response)

    env = os.environ.copy()
    env.update(
        AUTOSHIELD_API_TOKEN=token,
        AUTOSHIELD_DATABASE_URL="sqlite:///" + str(private / "state.db"),
        AUTOSHIELD_ARTIFACT_DIRECTORY=str(private / "artifacts"),
    )
    if args.authorize_shadow:
        env["AUTOSHIELD_SHADOW_AUTHORIZED"] = "1"
    api_log = (private / "api.log").open("wb")
    capture_log = (private / "capture.log").open("wb")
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
        ],
        env=env,
        cwd=ROOT,
        stdout=api_log,
        stderr=api_log,
    )
    capture = None
    probe_stop = threading.Event()
    probe_thread = None
    probe_events = []
    probe_errors = []
    probe_hints = []
    worker = None
    result = {}
    errors = []
    capture_ready = threading.Event()
    provider_ref = []
    readiness = {}
    def observe_capture(provider):
        provider_ref.append(provider)
        capture_ready.set()
    try:
        deadline = time.monotonic() + 45
        while True:
            try:
                api("network/summary")
                break
            except OSError:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Private API startup failed")
                time.sleep(0.2)
        source = api(
            "network-sensors",
            dict(
                name="Actual authorized benign loopback packet test",
                interface=INTERFACE,
                provider="tshark_fields_v1",
                mode="live",
                authorized_source=True,
            ),
        )

        def notification_probe():
            try:
                from websockets.sync.client import connect

                with connect(
                    origin.replace("http://", "ws://") + "/api/events", max_size=131072
                ) as ws:
                    ws.send(json.dumps({"token": token}))
                    seen = set()
                    while not probe_stop.is_set():
                        message = json.loads(ws.recv(timeout=3))
                        if message.get("type") != "network_changed":
                            continue
                        probe_hints.append(
                            (time.time_ns() - message["server_sent_wall_ns"]) / 1e6
                        )
                        for detection in api("network/detections"):
                            if (
                                detection["sensor_id"] != source["id"]
                                or detection["id"] in seen
                            ):
                                continue
                            seen.add(detection["id"])
                            received = time.time_ns()
                            decision = detection["evidence"].get(
                                "first_decision_time_ns"
                            )
                            probe_events.append(
                                {
                                    "detection_id": detection["id"],
                                    "category": detection["category"],
                                    "source_kind": detection["source_kind"],
                                    "decision_to_ws_hint_and_http_client_observation_ms": (
                                        (received - decision) / 1e6
                                        if decision
                                        else None
                                    ),
                                }
                            )
            except Exception as exc:
                probe_errors.append(type(exc).__name__)

        probe_thread = threading.Thread(target=notification_probe)
        probe_thread.start()
        bpf = (
            "host 127.0.0.1 and ((tcp and ("
            + " or ".join("port " + str(n) for n in [ports[0]] + ports[2:])
            + ")) or (udp and port "
            + str(ports[1])
            + "))"
        )
        reference = private / "controlled.pcap"
        capture = subprocess.Popen(
            [
                str(
                    Path(binary).with_name(
                        "dumpcap.exe" if os.name == "nt" else "dumpcap"
                    )
                ),
                "-i",
                INTERFACE,
                "-f",
                bpf,
                "-a",
                "duration:" + str(45 + args.workload_seconds),
                "-F",
                "pcap",
                "-w",
                str(reference),
            ],
            stdout=capture_log,
            stderr=capture_log,
        )

        def collect():
            try:
                result.update(
                    run(
                        origin,
                        source["id"],
                        source["sensor_token"],
                        INTERFACE,
                        seconds=47 + args.workload_seconds,
                        capture_observer=observe_capture,
                        authorized=True,
                        capture_tcp_ports=[ports[0]] + ports[2:],
                        capture_udp_ports=[ports[1]],
                        flow_state_cap=args.flow_state_cap,
                        delivery_policy=args.delivery_policy,
                    )
                )
            except Exception as exc:
                errors.append(type(exc).__name__ + ": " + str(exc))

        worker = threading.Thread(target=collect)
        worker.start()
        from autoshield.network.readiness import wait_for_condition
        readiness["both_collectors_seconds"] = wait_for_condition(
            lambda: capture_ready.is_set() and reference.exists() and reference.stat().st_size >= 24,
            lambda: capture.poll() is None and worker.is_alive() and not errors,
            timeout=35,
        )
        # Probes use only the owned UDP listener, and are retained as explicit
        # readiness evidence. Measured scenario boundaries begin afterward.
        probe_start = time.time_ns()
        probe_count = 0
        def delivered():
            nonlocal probe_count
            if provider_ref[0].health()["parsed_packets"] > 0:
                return True
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.sendto(b"AutoShield readiness", udp.getsockname())
            probe_count += 1
            return False
        readiness["packet_delivery_seconds"] = wait_for_condition(
            delivered, lambda: capture.poll() is None and worker.is_alive() and not errors, timeout=10)
        readiness.update(probe_start_ns=probe_start, probe_end_ns=time.time_ns(),
                         probe_datagrams=probe_count, packet_delivery_verified=True,
                         scope="Owned UDP readiness probes retained in total capture; excluded from scenario workloads by timestamps. Total packet counts include probes.")

        udp.settimeout(0.05)
        while True:
            try:
                udp.recvfrom(64)
            except socket.timeout:
                break
        udp.settimeout(5)

        def serve():
            peer, _ = tcp.accept()
            with peer:
                for _ in range(10):
                    data = peer.recv(64)
                    if not data:
                        break
                    peer.sendall(data)

        responder = threading.Thread(target=serve)
        responder.start()
        payload = b"AutoShield benign reference"
        ordinary_start = time.time_ns()
        with socket.create_connection(("127.0.0.1", ports[0]), timeout=3) as client:
            for _ in range(10):
                client.sendall(payload)
                assert client.recv(64) == payload
                time.sleep(0.03)
        responder.join(5)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            for _ in range(10):
                client.sendto(payload, ("127.0.0.1", ports[1]))
                data, peer = udp.recvfrom(64)
                udp.sendto(data, peer)
                assert client.recvfrom(64)[0] == payload
        time.sleep(0.5)
        benign_summary = api("network/summary")
        assert benign_summary["detections_retained"] == 0, benign_summary
        scenario_events.append(
            {
                "scenario": "ordinary_owned_echo",
                "start_ns": ordinary_start,
                "end_ns": time.time_ns(),
                "intent": "benign",
                "expected_tcp_echoes": 10,
                "expected_udp_echoes": 10,
                "label_mapping": "Not assigned to exported units automatically",
            }
        )
        if listeners:
            for listener in listeners:
                with socket.socket() as client:
                    client.bind(("127.0.0.1", 0))
                    client.settimeout(3)
                    client.connect(listener.getsockname())
                    peer, _ = listener.accept()
                    peer.close()
                time.sleep(0.1)
        if burst:
            # Fixed before capture: threshold remains the server default 50/s.
            # Align the controlled burst away from a bucket boundary; no labels
            # or detector outcomes influence the workload or thresholds.
            delay = (1.1 - time.time() % 1) % 1
            time.sleep(delay)
            began = time.time_ns()
            success = 0
            for _ in range(60):
                try:
                    with socket.create_connection(burst.getsockname(), timeout=2):
                        pass
                    success += 1
                except OSError as exc:
                    burst_errors.append(type(exc).__name__)
                # No artificial per-connect sleep: record achieved rates;
                # Windows sleep granularity made v1's intended burst too slow.
            scenario_events.append(
                {
                    "scenario": "intentional_benign_connection_burst",
                    "start_ns": began,
                    "end_ns": time.time_ns(),
                    "requested_connections": 60,
                    "successful_connect_calls": success,
                    "intent": "benign positive control for a rate heuristic; not an attack",
                }
            )
            began = time.time_ns()
            deadline = time.monotonic() + args.workload_seconds
            success = 0
            while time.monotonic() < deadline:
                tick = time.monotonic()
                try:
                    with socket.create_connection(burst.getsockname(), timeout=2):
                        pass
                    success += 1
                except OSError as exc:
                    burst_errors.append(type(exc).__name__)
                time.sleep(max(0, 0.05 - (time.monotonic() - tick)))
            scenario_events.append(
                {
                    "scenario": "sustained_benign_connections",
                    "start_ns": began,
                    "end_ns": time.time_ns(),
                    "target_connections_per_s": 20,
                    "successful_connect_calls": success,
                    "intent": "benign resource-pressure control",
                }
            )
        capture.wait(timeout=65 + args.workload_seconds)
        worker.join(25)
        assert not worker.is_alive() and not errors, errors
        assert capture.returncode == 0
        native = list(read_pcap(reference, "parity"))
        command = [
            binary,
            "-n",
            "-r",
            str(reference),
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ]
        for field in TSHARK_FIELDS:
            command += ["-e", field]
        output = subprocess.run(
            command, capture_output=True, text=True, timeout=20, check=True
        )
        tshark = [
            parse_tshark_fields(line, "parity") for line in output.stdout.splitlines()
        ]
        assert len(native) == len(tshark) > 0
        fields = [
            "time_ns",
            "source",
            "destination",
            "protocol",
            "source_port",
            "destination_port",
            "wire_bytes",
            "captured_bytes",
            "l3_bytes",
            "transport_payload_bytes",
            "tcp_flags",
        ]
        differences = [
            {
                "packet": i + 1,
                "field": f,
                "native": getattr(a, f),
                "tshark": getattr(b, f),
            }
            for i, (a, b) in enumerate(zip(native, tshark))
            for f in fields
            if getattr(a, f) != getattr(b, f)
        ]

        def aggregate(packets):
            engine = FlowEngine()
            rows = []
            for packet in packets:
                rows += engine.observe(packet)
            rows += engine.finish()
            return rows

        left, right = aggregate(native), aggregate(tshark)
        text = (private / "capture.log").read_text(errors="replace")
        count = re.search(r"Packets captured:\s*(\d+)", text)
        report = {
            "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "mode": "actual_authorized_loopback",
            "readiness": readiness,
            "execution_status": "completed_measured_trial",
            "interface": INTERFACE,
            "visibility": "Only controlled TCP/UDP ports on this host; no Wi-Fi or LAN-wide visibility",
            "tshark_version": subprocess.run(
                [binary, "--version"], capture_output=True, text=True, check=True
            ).stdout.splitlines()[0],
            "expected_application_exchanges": {
                "tcp_echoes": 10,
                "udp_echoes": 10,
                "payload_bytes_per_message": len(payload),
            },
            "reference_packets": len(native),
            "reference_filter": bpf,
            "capture_reported_packets": int(count[1]) if count else None,
            "native_tshark_differences": differences[:100],
            "difference_count": len(differences),
            "reference_flow_equivalence": left == right,
            "reference_flow_count": len(left),
            "agent": result,
            "live_summary": api("network/summary"),
            "reference_sha256": hashlib.sha256(reference.read_bytes()).hexdigest(),
            "raw_reference_retention": "Private local verification file only, fixed benign payload; not committed",
            "attack_detection_accuracy": None,
            "historical_compatibility": "Still blocked; native/TShark parity does not establish CSE/NF parity",
        }
        report["shadow"] = api("native/shadow")
        report["benign_control_summary"] = benign_summary
        report["intentional_benign_fanout_peers"] = len(listeners)
        report["detections"] = api("network/detections")
        report["coverage"] = api("network/coverage")
        report["window_delivery"] = api(
            "network/window-delivery/"
            + source["id"]
            + "?expected_windows="
            + str(result["window_counters"]["exported_windows"])
        )
        time.sleep(1.25)
        probe_stop.set()
        probe_thread.join(4)
        report["notification_probe"] = {
            "first_observed_detections": probe_events,
            "all_final_detection_ids_seen": {
                d["id"] for d in report["detections"]
            }.issubset({d["detection_id"] for d in probe_events}),
            "hint_frame_delays_ms": probe_hints,
            "errors": probe_errors,
            "scope": "Same-host authenticated WebSocket coalesced hint followed by HTTP evidence fetch; client timestamps include polling and request overhead. Not durable alert transport, pure WebSocket latency or browser rendering.",
        }
        report["decision_latency_by_resolution"] = [
            {
                "category": d["category"],
                "source_kind": d["source_kind"],
                "reference": d["evidence"].get("first_event_time_reference"),
                "event_boundary_to_first_decision_ms": (
                    d["evidence"]["first_decision_time_ns"] - d["first_ns"]
                )
                / 1e6,
            }
            for d in report["detections"]
            if "first_decision_time_ns" in d["evidence"]
        ]
        report["configuration"] = {
            "flow_state_cap": args.flow_state_cap,
            "delivery_policy": args.delivery_policy,
            "workload_seconds": args.workload_seconds,
            "window_attempt_threshold_per_s": 50,
            "total_queue_record_budget": 320,
            "workload_revision": "v5_explicit_readiness_probe_boundaries",
        }
        report["packet_accounting"] = {
            "reference_packets": len(native),
            "live_parsed_packets": result["collector"]["parsed_packets"],
            "live_vs_reference_count_matches": len(native)
            == result["collector"]["parsed_packets"],
            "collector_queue_drops": result["collector"]["queue_dropped"],
            "processed_flow_input_packets": result["flow_counters"]["packets"],
            "processed_window_input_packets": result["window_counters"][
                "input_packets"
            ],
            "retained_packet_details": report["live_summary"][
                "retained_observation_counts"
            ].get("packet_metadata", 0),
            "scope": "Distinct capture sessions can disagree; do not infer zero kernel loss. Raw-detail delivery loss is separate from collector loss and aggregation coverage.",
        }
        report["scenario_events"] = scenario_events
        report["workload_errors"] = burst_errors
        report["incident_evidence"] = [
            api("network/incidents/" + r["id"]) for r in api("network/incidents")
        ]
        report["label_status"] = (
            "All workloads intentionally benign; no automatic packet/flow/window ML labels or attack-diversity claim"
        )
        report["trigger_packet_to_first_decision_ms"] = [
            (d["evidence"]["first_decision_time_ns"] - d["first_ns"]) / 1e6
            for d in report["detections"]
            if "first_decision_time_ns" in d["evidence"]
            and d["source_kind"] == "packet_metadata"
        ]
        report["decision_latency_scope"] = (
            "Same-host packet capture timestamp that first met the rule to server decision timestamp; excludes transaction commit, WebSocket and browser. Not time from first suspicious packet or confirmed attack."
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        assert (
            not differences and left == right
        ), "Parser mismatch recorded; investigate before inference"
        assert (
            result["flow_counters"]["packets"] > 0 and result["accepted"] > 0
        ), "Live ingestion was empty; reference capture alone is insufficient"
        if listeners:
            assert (
                report["live_summary"]["detections_retained"] >= 1
            ), "Expected controlled fanout was not observed"
    finally:
        tcp.close()
        udp.close()
        burst_stop.set()
        if burst:
            burst.close()
        if burst_thread:
            burst_thread.join(timeout=2)
        probe_stop.set()
        if probe_thread:
            probe_thread.join(timeout=4)
        for listener in listeners:
            listener.close()
        if capture and capture.poll() is None:
            capture.terminate()
            capture.wait(5)
        if worker and worker.is_alive():
            worker.join(15)
        server.terminate()
        try:
            server.wait(5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(3)
        api_log.close()
        capture_log.close()


if __name__ == "__main__":
    main()
