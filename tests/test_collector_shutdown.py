"""Regression for already-parsed tail packets stranded at live shutdown."""

import io, json, queue, threading, time, uuid
from packet_reference import ethernet_ipv4
from autoshield.network.packets import decode_packet
from autoshield.packet_agent import run


def test_parsed_tail_is_drained_before_flow_and_window_finish(monkeypatch):
    raw = ethernet_ipv4()
    packet = decode_packet(raw, time.time_ns(), len(raw), 1, str(uuid.uuid4()))

    class Provider:
        def __init__(self, *args, **kwargs):
            self.queue = queue.Queue(256)
            self.queue.put((packet, time.perf_counter_ns()))
            self.session = "tail-regression"
            self.capture_filter = "owned fixture only"
            self.process = None
            self.capture_announced = threading.Event()
            self.capture_announced.set()
            self.stopped = False

        def start(self):
            pass

        def stop(self):
            self.stopped = True

        def poll(self, maximum=64):
            if not self.stopped:
                return []
            result = []
            while not self.queue.empty():
                result.append(self.queue.get_nowait())
            return result

        def health(self):
            return {
                "running": False,
                "process_exit_code": None,
                "parsed_packets": 1,
                "queue_depth": self.queue.qsize(),
            }

    monkeypatch.setattr("autoshield.packet_agent.TsharkPacketProvider", Provider)

    def response(request, timeout):
        body = json.loads(request.data)
        return io.BytesIO(
            json.dumps({"accepted": len(body["events"]), "duplicates": 0}).encode()
        )

    monkeypatch.setattr("autoshield.packet_agent.urllib.request.urlopen", response)
    result = run(
        "http://127.0.0.1:12345",
        str(uuid.uuid4()),
        "x" * 40,
        "fixture-only",
        authorized=True,
        seconds=1,
    )
    assert result["collector"]["queue_depth"] == 0
    assert (
        result["flow_counters"]["packets"]
        == result["window_counters"]["input_packets"]
        == 1
    )
    assert result["shutdown_unprocessed_packets"] == result["remaining_events"] == 0
    assert result["collector_shutdown_complete"]


def test_idle_watermark_cannot_overtake_known_queued_packets(monkeypatch):
    raw = ethernet_ipv4()
    now = time.time_ns()
    packets = [
        decode_packet(raw, now - i * 10**9, len(raw), 1, str(uuid.uuid4()))
        for i in (5, 4)
    ]

    class Provider:
        def __init__(self, *args, **kwargs):
            self.queue = queue.Queue(256)
            for p in packets:
                self.queue.put((p, time.perf_counter_ns()))
            self.process = None
            self.session = "queued-event-time"
            self.capture_filter = "fixture only"
            self.capture_announced = threading.Event()
            self.capture_announced.set()

        def start(self):
            pass

        def stop(self):
            pass

        def poll(self, maximum=64):
            return [] if self.queue.empty() else [self.queue.get_nowait()]

        def health(self):
            return {
                "running": False,
                "process_exit_code": None,
                "queue_depth": self.queue.qsize(),
            }

    monkeypatch.setattr("autoshield.packet_agent.TsharkPacketProvider", Provider)

    def response(request, timeout):
        body = json.loads(request.data)
        return io.BytesIO(
            json.dumps({"accepted": len(body["events"]), "duplicates": 0}).encode()
        )

    monkeypatch.setattr("autoshield.packet_agent.urllib.request.urlopen", response)
    result = run(
        "http://127.0.0.1:12345",
        str(uuid.uuid4()),
        "x" * 40,
        "fixture-only",
        authorized=True,
        seconds=1,
    )
    assert (
        result["flow_counters"]["late_packets"]
        == result["window_counters"]["late_packets"]
        == 0
    )
    assert result["window_counters"]["accepted_ip_packets"] == 2
