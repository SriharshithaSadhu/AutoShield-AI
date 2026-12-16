"""Payload-minimized packet/flow agent. Live capture needs explicit permission.

Native offline PCAP and TShark live metadata feed the same bounded FlowEngine.
No historical ML inference, packet payload retention or remote commands.
"""

from pathlib import Path
from collections import deque
import argparse, hashlib, json, os, queue, threading, time, urllib.request, urllib.error, uuid
import psutil
from .sensor_agent import validate_server
from .network.packets import read_pcap
from .network.providers import TsharkPacketProvider
from .network.flows import FlowEngine
from .network.normalize import wrap_packet, wrap_flow
from .network.windows import WindowEngine, wrap_window


class TelemetryBuffer:
    """Equal 320-record budget: FIFO or 16 window/48 flow/256 packet slots."""

    def __init__(self, policy="resolution_priority"):
        if policy not in ("fifo", "resolution_priority"):
            raise ValueError("Unknown delivery policy")
        self.policy = policy
        self.queues = (
            [queue.Queue(320)]
            if policy == "fifo"
            else [queue.Queue(16), queue.Queue(48), queue.Queue(256)]
        )

    def channel(self, item):
        kind = item[0]["telemetry_type"]
        return (
            self.queues[0]
            if self.policy == "fifo" or kind in ("window_summary", "sensor_health")
            else self.queues[2] if kind == "packet_metadata" else self.queues[1]
        )

    def put(self, item, timeout):
        self.channel(item).put(item, timeout=timeout)

    def put_nowait(self, item):
        self.channel(item).put_nowait(item)

    def get_nowait(self):
        for channel in self.queues:
            try:
                return channel.get_nowait()
            except queue.Empty:
                pass
        raise queue.Empty()

    def qsize(self):
        return sum(q.qsize() for q in self.queues)

    def empty(self):
        return all(q.empty() for q in self.queues)


def percentile(values):
    ordered = sorted(values)
    if not ordered:
        return None
    rank = (len(ordered) - 1) * 0.95
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def run(
    server,
    sensor_id,
    token,
    interface,
    pcap=None,
    mode="live",
    seconds=None,
    authorized=False,
    max_packets=10000,
    capture_ports=(),
    flow_state_cap=1024,
    enable_windows=True,
    delivery_policy="resolution_priority",
    capture_tcp_ports=(),
    capture_udp_ports=(),
):
    server = validate_server(server)
    if (
        type(flow_state_cap) is not int
        or not 1 <= flow_state_cap <= 16384
        or delivery_policy not in ("fifo", "resolution_priority")
        or type(enable_windows) is not bool
    ):
        raise ValueError(
            "Invalid flow/window/delivery configuration before capture startup"
        )
    uuid.UUID(sensor_id)
    if len(token) < 32:
        raise ValueError("A private per-sensor token is required")
    if (
        not 1 <= max_packets <= 1000000
        or seconds is not None
        and not 1 <= seconds <= 86400
    ):
        raise ValueError("Invalid capture duration/packet limit")
    if pcap is not None and mode == "live" or pcap is None and mode != "live":
        raise ValueError("Offline PCAP and live provenance cannot be interchanged")
    if pcap:
        pcap = Path(pcap)
        if pcap.stat().st_size > 128 * 1024**2:
            raise ValueError("Offline file exceeds 128 MiB integration budget")
        h = hashlib.sha256()
        with pcap.open("rb") as f:
            for b in iter(lambda: f.read(1024 * 1024), b""):
                h.update(b)
        source = "pcap-sha256:" + h.hexdigest()
        provider = None
    else:
        provider = TsharkPacketProvider(
            interface,
            authorized,
            ports=capture_ports,
            tcp_ports=capture_tcp_ports,
            udp_ports=capture_udp_ports,
        )
        try:
            provider.start()
            if not provider.capture_announced.wait(timeout=8):
                raise RuntimeError(
                    "TShark did not announce capture startup: "
                    + "; ".join(provider.health().get("diagnostics", []))
                )
        except BaseException:
            provider.stop()
            raise
        source = provider.session
    buffer = TelemetryBuffer(delivery_policy)
    stop = threading.Event()
    done = threading.Event()
    flow = FlowEngine(max_flows=flow_state_cap)
    windows = (
        WindowEngine(source, observation_start_ns=time.time_ns() if not pcap else None)
        if enable_windows
        else None
    )
    peak_occupancy = 0
    process = psutil.Process()
    cpu_started = sum(process.cpu_times()[:2])
    resource_stop = threading.Event()
    resources = {
        "sampled_peak_agent_rss_bytes": process.memory_info().rss,
        "sampled_peak_capture_tree_rss_bytes": None,
        "sampled_capture_cpu_s": None,
    }

    def sample_resources():
        while not resource_stop.wait(0.2):
            resources["sampled_peak_agent_rss_bytes"] = max(
                resources["sampled_peak_agent_rss_bytes"], process.memory_info().rss
            )
            if provider and provider.process and provider.process.poll() is None:
                try:
                    root = psutil.Process(provider.process.pid)
                    members = [root] + root.children(recursive=True)
                    rss = cpu = 0
                    for member in members:
                        try:
                            rss += member.memory_info().rss
                            cpu += sum(member.cpu_times()[:2])
                        except psutil.NoSuchProcess:
                            pass
                    resources["sampled_peak_capture_tree_rss_bytes"] = max(
                        resources["sampled_peak_capture_tree_rss_bytes"] or 0, rss
                    )
                    resources["sampled_capture_cpu_s"] = max(
                        resources["sampled_capture_cpu_s"] or 0, cpu
                    )
                except psutil.Error:
                    pass

    resource_thread = threading.Thread(target=sample_resources, daemon=True)
    resource_thread.start()
    counters = {
        "outbound_queue_high_water": 0,
        "packet_processing_ns_total": 0,
        "packet_processing_ns_max": 0,
        "shutdown_unprocessed_packets": 0,
        "observed_events": 0,
        "queue_dropped": 0,
        "packet_queue_dropped": 0,
        "summary_queue_dropped": 0,
        "window_queue_dropped": 0,
        "delivery_errors": 0,
        "collection_errors": 0,
    }
    last_error = None
    waits = deque(maxlen=256)
    serial = deque(maxlen=256)
    http = deque(maxlen=256)
    server_times = deque(maxlen=256)
    detection_times = deque(maxlen=256)
    pending = []
    accepted = duplicates = 0
    fatal = None
    started = time.perf_counter()

    def put(event):
        counters["observed_events"] += 1
        if pcap:
            while not stop.is_set():
                try:
                    buffer.put((event, time.perf_counter()), timeout=0.1)
                    return
                except queue.Full:
                    continue
        else:
            try:
                buffer.put_nowait((event, time.perf_counter()))
            except queue.Full:
                counters["queue_dropped"] += 1
                counters[
                    (
                        "packet_queue_dropped"
                        if event["telemetry_type"] == "packet_metadata"
                        else "summary_queue_dropped"
                    )
                ] += 1
                if event["telemetry_type"] == "window_summary":
                    counters["window_queue_dropped"] += 1

    def packet(p):
        nonlocal peak_occupancy
        tick = time.perf_counter_ns()
        put(
            wrap_packet(
                p,
                interface,
                source,
                mode,
                "native_pcap_v1" if pcap else "tshark_fields_v1",
            )
        )
        before = len(flow.flows)
        evictions = flow.counters["capacity_evictions"]
        exports = flow.observe(p)
        created = len(flow.flows) - before + len(exports)
        peak_occupancy = max(peak_occupancy, before, len(flow.flows), int(created > 0))
        for exported in exports:
            put(wrap_flow(exported, interface, source, mode))
        if windows:
            for row in windows.observe(
                p, created, flow.counters["capacity_evictions"] - evictions
            ):
                put(wrap_window(row, interface, source, mode))
        elapsed = time.perf_counter_ns() - tick
        counters["packet_processing_ns_total"] += elapsed
        counters["packet_processing_ns_max"] = max(
            counters["packet_processing_ns_max"], elapsed
        )
        counters["outbound_queue_high_water"] = max(
            counters["outbound_queue_high_water"], buffer.qsize()
        )

    def produce():
        nonlocal last_error
        try:
            if pcap:
                for p in read_pcap(pcap, source, max_packets):
                    if stop.is_set():
                        break
                    packet(p)
            else:
                count = 0
                while not stop.is_set() and (
                    seconds is None or time.perf_counter() - started < seconds
                ):
                    batch = provider.poll()
                    for p, _ in batch:
                        if count >= max_packets:
                            break
                        packet(p)
                        count += 1
                    # Packet event time already advanced both engines. Wall
                    # clock is an idle watermark only: never overtake known
                    # queued metadata and make processing backlog appear late.
                    if not batch and provider.health()["queue_depth"] == 0:
                        for exported in flow.advance(time.time_ns()):
                            put(wrap_flow(exported, interface, source, mode))
                        if windows:
                            for row in windows.advance(time.time_ns()):
                                put(wrap_window(row, interface, source, mode))
                    if count >= max_packets:
                        break
                    if not provider.health()["running"] and not batch:
                        if provider.health()["process_exit_code"]:
                            raise RuntimeError(
                                "Capture process exited; check permissions and local TShark installation"
                            )
                        break
                    if provider.health()["queue_depth"] == 0:
                        stop.wait(0.05)
        except (ValueError, OSError, RuntimeError) as exc:
            counters["collection_errors"] += 1
            last_error = str(exc)[:200]
        finally:
            if provider:
                # Stop the owned capture before final aggregation. Drain only
                # already-parsed bounded queue records, respecting packet cap.
                provider.stop()
                for p, _ in provider.poll(maximum=provider.queue.maxsize):
                    if count < max_packets:
                        packet(p)
                        count += 1
                    else:
                        counters["shutdown_unprocessed_packets"] += 1
            for exported in flow.finish():
                put(wrap_flow(exported, interface, source, mode))
            if windows:
                for row in windows.finish():
                    put(wrap_window(row, interface, source, mode))
            done.set()

    worker = threading.Thread(target=produce, daemon=True)
    worker.start()

    def send():
        nonlocal accepted, duplicates, pending
        while len(pending) < 32:
            try:
                event, queued = buffer.get_nowait()
                waits.append((time.perf_counter() - queued) * 1000)
                pending.append(event)
            except queue.Empty:
                break
        health = {
            **counters,
            "collecting": not done.is_set(),
            "queue_depth": buffer.qsize() + len(pending),
            "rss_bytes": process.memory_info().rss,
            "process_cpu_s": sum(process.cpu_times()[:2]),
            "mode": "network_metadata_only",
            "kernel_packet_drops": None,
            "collector_counters": (
                provider.health()
                if provider
                else {"pcap_packets": flow.counters["packets"]}
            ),
            "flow_counters": dict(flow.counters),
            "window_counters": dict(windows.counters) if windows else {},
            "flow_state_capacity": flow_state_cap,
            "delivery_policy": delivery_policy,
            "peak_flow_occupancy": peak_occupancy,
            "queue_wait_p95_ms": percentile(waits),
            "serialization_p95_ms": percentile(serial),
            "http_roundtrip_p95_ms": percentile(http),
            "capture_finished": done.is_set(),
            "last_error": last_error,
        }
        health["collector_counters"] = {
            k: v for k, v in health["collector_counters"].items() if type(v) is int
        }
        tick = time.perf_counter()
        body = json.dumps({"health": health, "events": pending}).encode()
        serial.append((time.perf_counter() - tick) * 1000)
        request = urllib.request.Request(
            server + "/api/sensors/" + sensor_id + "/network-events",
            data=body,
            headers={"Content-Type": "application/json", "X-Sensor-Token": token},
            method="POST",
        )
        tick = time.perf_counter()
        with urllib.request.urlopen(request, timeout=5) as response:
            ack = json.load(response)
        http.append((time.perf_counter() - tick) * 1000)
        if isinstance(ack.get("server_processing_ms"), (float, int)):
            server_times.append(ack["server_processing_ms"])
        if isinstance(ack.get("detection_and_asset_ms"), (float, int)):
            detection_times.append(ack["detection_and_asset_ms"])
        accepted += ack["accepted"]
        duplicates += ack["duplicates"]
        pending = []

    try:
        while True:
            try:
                send()
            except urllib.error.HTTPError as exc:
                counters["delivery_errors"] += 1
                if exc.code in (401, 403, 404, 413, 422):
                    fatal = f"HTTP {exc.code}: credential or network observation contract rejected"
                    break
            except (OSError, ValueError):
                counters["delivery_errors"] += 1
            if done.is_set() and buffer.empty() and not pending:
                break
            if seconds is not None and time.perf_counter() - started > seconds + 10:
                break
            stop.wait(
                0.5
                if pending
                else 0.01 if not buffer.empty() else 0.1 if pcap else 0.25
            )
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if provider:
            provider.stop()
        worker.join(timeout=3)
        if not fatal:
            deadline = time.perf_counter() + 5
            for _ in range(9):
                try:
                    send()
                except (OSError, ValueError):
                    counters["delivery_errors"] += 1
                    break
                if buffer.empty() and not pending or time.perf_counter() > deadline:
                    break
        resource_stop.set()
        resource_thread.join(timeout=1)
    return {
        "provider": "native_pcap_v1" if pcap else "tshark_fields_v1",
        "capture_filter": None if pcap else provider.capture_filter,
        "mode": mode,
        **counters,
        "accepted": accepted,
        "duplicates": duplicates,
        "flow_counters": flow.counters,
        "window_counters": dict(windows.counters) if windows else {},
        "flow_state_capacity": flow_state_cap,
        "delivery_policy": delivery_policy,
        "peak_flow_occupancy": peak_occupancy,
        "collector": provider.health() if provider else {"provider": "native_pcap_v1"},
        "remaining_events": buffer.qsize() + len(pending),
        "collector_shutdown_complete": not worker.is_alive(),
        "queue_wait_p95_ms": percentile(waits),
        "serialization_p95_ms": percentile(serial),
        "http_roundtrip_p95_ms": percentile(http),
        "server_processing_p95_ms": percentile(server_times),
        "detection_and_asset_p95_ms": percentile(detection_times),
        "timing_scope": "Bounded last-256 samples; HTTP includes server work. No browser/WebSocket delivery measurement or pure transport isolation.",
        "fatal_delivery_error": fatal,
        "last_error": last_error,
        "wall_s": time.perf_counter() - started,
        "rss_bytes": process.memory_info().rss,
        "resources": {
            **resources,
            "process_cpu_delta_s": sum(process.cpu_times()[:2]) - cpu_started,
            "scope": "200ms sampled current process and owned live capture tree. In the lab, current process also hosts workload/orchestration threads; excludes API/reference-capture processes. Not unique physical memory or Pi measurements.",
        },
        "scope": "Header metadata and first-observed-direction flow segments. Offline/reference input is not live capture; no ML or verified attack labels.",
    }


def main():
    import signal

    def graceful_stop(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, graceful_stop)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server", default="http://127.0.0.1:8000")
    p.add_argument("--sensor-id", required=True)
    p.add_argument("--interface", required=True)
    p.add_argument("--pcap", type=Path)
    p.add_argument(
        "--mode", choices=["live", "offline_pcap", "reference_fixture"], default="live"
    )
    p.add_argument("--seconds", type=float)
    p.add_argument("--max-packets", type=int, default=10000)
    p.add_argument("--authorize-capture", action="store_true")
    p.add_argument("--flow-state-cap", type=int, default=1024)
    p.add_argument("--disable-windows", action="store_true")
    p.add_argument(
        "--delivery-policy",
        choices=["fifo", "resolution_priority"],
        default="resolution_priority",
    )
    p.add_argument("--tcp-capture-port", type=int, action="append", default=[])
    p.add_argument("--udp-capture-port", type=int, action="append", default=[])
    p.add_argument(
        "--capture-port",
        type=int,
        action="append",
        default=[],
        help="Limit live capture to explicit authorized test/service ports",
    )
    a = p.parse_args()
    try:
        r = run(
            a.server,
            a.sensor_id,
            os.getenv("AUTOSHIELD_SENSOR_TOKEN", ""),
            a.interface,
            a.pcap,
            a.mode,
            a.seconds,
            a.authorize_capture,
            a.max_packets,
            a.capture_port,
            a.flow_state_cap,
            not a.disable_windows,
            a.delivery_policy,
            a.tcp_capture_port,
            a.udp_capture_port,
        )
    except (ValueError, OSError, RuntimeError) as exc:
        p.error(str(exc))
    except KeyboardInterrupt:
        p.exit(130, "Stopped during capture startup\n")
    print(json.dumps(r, indent=2))
    if r["fatal_delivery_error"] or r["collection_errors"]:
        p.exit(2)


if __name__ == "__main__":
    main()
