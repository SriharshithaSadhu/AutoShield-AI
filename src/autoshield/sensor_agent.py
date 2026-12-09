"""Local-first telemetry agent. No packet payloads, remote commands or ML claims."""

import argparse, json, os, queue, threading, time, urllib.request, urllib.error, urllib.parse
from collections import deque
from .sensors import ConnectionTableSensor


def validate_server(server):
    parsed = urllib.parse.urlparse(server)
    if (
        parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise ValueError("Use a server origin without embedded credentials or paths")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("HTTP(S) origin required")
    if parsed.scheme != "https" and parsed.hostname not in (
        "localhost",
        "127.0.0.1",
        "::1",
    ):
        raise ValueError(
            "Remote agents require verified HTTPS; plaintext permitted only on loopback"
        )
    return server.rstrip("/")


def run_agent(
    server,
    sensor_id,
    token,
    interface="loopback",
    seconds=None,
    poll_interval=0.5,
    queue_cap=256,
):
    server = validate_server(server)
    import uuid

    uuid.UUID(sensor_id)
    if not token or len(token) < 32:
        raise ValueError("Set the private per-sensor token, not the operator token")
    if not 1 <= queue_cap <= 512 or not 0.1 <= poll_interval <= 10:
        raise ValueError("Invalid bounded agent settings")
    collector = ConnectionTableSensor(interface)
    collector.start()
    buffer = queue.Queue(queue_cap)
    stop = threading.Event()
    counters = {"queue_dropped": 0, "delivery_errors": 0}
    pending = []
    sent = 0
    delivery = deque(maxlen=256)
    waits = deque(maxlen=256)
    serialization = deque(maxlen=256)
    server_processing = deque(maxlen=256)
    started = time.perf_counter()

    def collect():
        while not stop.is_set():
            for event in collector.poll():
                try:
                    buffer.put_nowait((event, time.perf_counter()))
                except queue.Full:
                    counters["queue_dropped"] += 1
            stop.wait(poll_interval)

    worker = threading.Thread(target=collect, name="connection-observer", daemon=True)
    worker.start()

    def send():
        nonlocal sent, pending
        while len(pending) < 64:
            try:
                event, queued_at = buffer.get_nowait()
                waits.append((time.perf_counter() - queued_at) * 1000)
                pending.append(event)
            except queue.Empty:
                break
        health = {
            **collector.health(),
            **counters,
            "queue_depth": buffer.qsize() + len(pending),
        }
        tick = time.perf_counter()
        body = json.dumps({"health": health, "events": pending}).encode()
        serialization.append((time.perf_counter() - tick) * 1000)
        request = urllib.request.Request(
            server + "/api/sensors/" + sensor_id + "/telemetry",
            data=body,
            headers={"Content-Type": "application/json", "X-Sensor-Token": token},
            method="POST",
        )
        tick = time.perf_counter()
        with urllib.request.urlopen(request, timeout=5) as response:
            ack = json.load(response)
        delivery.append((time.perf_counter() - tick) * 1000)
        if isinstance(ack.get("processing_ms"), (int, float)):
            server_processing.append(ack["processing_ms"])
        sent += ack["accepted"]
        pending = []

    fatal = None
    try:
        while seconds is None or time.perf_counter() - started < seconds:
            try:
                send()
            except urllib.error.HTTPError as exc:
                counters["delivery_errors"] += 1
                if exc.code in (401, 403, 404, 413, 422):
                    fatal = f"HTTP {exc.code}: enrollment, credential or telemetry contract rejected; inspect configuration."
                    break
            except (OSError, ValueError):
                counters["delivery_errors"] += 1
            # Drain queued batches promptly; a fixed one-second sleep after
            # every 64 events caps service rate and amplifies burst backlog.
            stop.wait(2 if pending else 0.02 if not buffer.empty() else 0.25)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        worker.join(timeout=5)
        collector.stop()
        # Best-effort final stopped heartbeat/drain. Remaining queue entries
        # are explicitly reported; no persistent/offline delivery claim.
        drain_deadline = time.perf_counter() + 5
        for _ in range(0 if fatal else 9):
            try:
                send()
            except (OSError, ValueError):
                counters["delivery_errors"] += 1
                break
            if (
                buffer.empty() and not pending
            ) or time.perf_counter() >= drain_deadline:
                break
    ordered = sorted(delivery)
    rank = (len(ordered) - 1) * 0.95 if ordered else 0
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    p95 = ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo) if ordered else None

    def percentile(values):
        a = sorted(values)
        if not a:
            return None
        k = (len(a) - 1) * 0.95
        i = int(k)
        return a[i] + (a[min(i + 1, len(a) - 1)] - a[i]) * (k - i)

    return dict(
        sensor_id=sensor_id,
        adapter="connection_table_v1",
        accepted_events=sent,
        **collector.health(),
        **counters,
        remaining_events=buffer.qsize() + len(pending),
        collector_shutdown_complete=not worker.is_alive(),
        fatal_delivery_error=fatal,
        http_roundtrip_p95_ms=p95,
        queue_wait_p95_ms=percentile(waits),
        serialization_p95_ms=percentile(serialization),
        server_processing_p95_ms=percentile(server_processing),
        wall_s=time.perf_counter() - started,
        scope="Actual OS socket-table polling and authenticated HTTP ingestion. Not packet capture, complete flow observation, IDS accuracy, collection-to-alert latency or Pi evidence.",
    )


def main():
    import signal

    def graceful_stop(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, graceful_stop)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server", default="http://127.0.0.1:8000")
    p.add_argument("--sensor-id", required=True)
    p.add_argument("--interface", default="loopback")
    p.add_argument("--seconds", type=float)
    p.add_argument("--queue-cap", type=int, default=256)
    a = p.parse_args()
    if a.seconds is not None and not 1 <= a.seconds <= 86400:
        p.error("Seconds must be in [1,86400]")
    try:
        result = run_agent(
            a.server,
            a.sensor_id,
            os.environ.get("AUTOSHIELD_SENSOR_TOKEN", ""),
            a.interface,
            a.seconds,
            queue_cap=a.queue_cap,
        )
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    print(json.dumps(result, indent=2))
    if result["fatal_delivery_error"]:
        p.exit(2, result["fatal_delivery_error"] + "\n")


if __name__ == "__main__":
    main()
