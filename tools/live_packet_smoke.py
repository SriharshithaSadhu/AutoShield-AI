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
    worker = None
    result = {}
    errors = []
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
                "duration:15",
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
                        seconds=17,
                        authorized=True,
                        capture_ports=ports,
                    )
                )
            except Exception as exc:
                errors.append(type(exc).__name__ + ": " + str(exc))

        worker = threading.Thread(target=collect)
        worker.start()
        time.sleep(5)
        if capture.poll() is not None:
            raise RuntimeError("Capture failed; inspect private capture.log")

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
        if listeners:
            for listener in listeners:
                with socket.socket() as client:
                    client.bind(("127.0.0.1", 0))
                    client.settimeout(3)
                    client.connect(listener.getsockname())
                    peer, _ = listener.accept()
                    peer.close()
                time.sleep(0.1)
        capture.wait(timeout=20)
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
        report["benign_control_summary"] = benign_summary
        report["intentional_benign_fanout_peers"] = len(listeners)
        report["detections"] = api("network/detections")
        report["trigger_packet_to_first_decision_ms"] = [
            (d["evidence"]["first_decision_time_ns"] - d["first_ns"]) / 1e6
            for d in report["detections"]
            if "first_decision_time_ns" in d["evidence"]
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
