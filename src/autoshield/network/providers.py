"""TShark metadata provider; never installs drivers or saves packet payloads."""

from collections import deque
import queue, shutil, subprocess, threading, time, uuid
import psutil
from .packets import TSHARK_FIELDS, parse_tshark_fields, read_pcap


class MissingCaptureDependency(RuntimeError):
    pass


def capture_inventory():
    binary = shutil.which("tshark")
    result = {
        "provider": "tshark_fields_v1",
        "binary_available": bool(binary),
        "interfaces": [],
        "status": "dependency_missing" if not binary else "not_capturing",
        "live_capture_executed": False,
    }
    if binary:
        try:
            r = subprocess.run(
                [binary, "-D"],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            result.update(
                interface_query_exit_code=r.returncode,
                interfaces=r.stdout.splitlines()[:64],
            )
            if r.returncode:
                result["status"] = "capture_interface_query_failed"
        except (OSError, subprocess.TimeoutExpired):
            result["status"] = "capture_interface_query_failed"
    return result


class TsharkPacketProvider:
    def __init__(self, interface, authorized=False, queue_cap=256):
        if (
            not interface
            or interface.startswith("-")
            or len(interface) > 200
            or any(c in interface for c in "\r\n\0")
        ):
            raise ValueError("Explicit valid interface required")
        if not 1 <= queue_cap <= 1024:
            raise ValueError("Invalid packet queue limit")
        self.interface = interface
        self.authorized = authorized
        self.queue = queue.Queue(queue_cap)
        self.stop_event = threading.Event()
        self.process = None
        self.session = str(uuid.uuid4())
        self.counters = {"parsed_packets": 0, "parse_errors": 0, "queue_dropped": 0}
        self.errors = deque(maxlen=8)

    def start(self):
        if not self.authorized:
            raise PermissionError(
                "Explicit --authorize-capture is required for the selected interface"
            )
        binary = shutil.which("tshark")
        if not binary:
            raise MissingCaptureDependency(
                "TShark is absent. Install official Wireshark/TShark and, on Windows, explicitly approved Npcap. No driver is installed automatically."
            )
        command = [
            binary,
            "-n",
            "-l",
            "-i",
            self.interface,
            "-f",
            "ip or ip6",
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ]
        for name in TSHARK_FIELDS:
            command += ["-e", name]
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        def read():
            while not self.stop_event.is_set():
                line = self.process.stdout.readline(8193)
                if not line:
                    break
                try:
                    if len(line) > 8192:
                        raise ValueError("Oversized metadata row")
                    packet = parse_tshark_fields(line, self.session)
                    self.counters["parsed_packets"] += 1
                    try:
                        self.queue.put_nowait((packet, time.perf_counter_ns()))
                    except queue.Full:
                        self.counters["queue_dropped"] += 1
                except (ValueError, TypeError, ArithmeticError):
                    self.counters["parse_errors"] += 1

        def stderr():
            while not self.stop_event.is_set():
                line = self.process.stderr.readline(1024)
                if not line:
                    break
                self.errors.append(line.strip()[:240])

        self.reader = threading.Thread(target=read, daemon=True)
        self.error_reader = threading.Thread(target=stderr, daemon=True)
        self.reader.start()
        self.error_reader.start()

    def poll(self, maximum=64):
        result = []
        for _ in range(maximum):
            try:
                result.append(self.queue.get_nowait())
            except queue.Empty:
                break
        return result

    def health(self):
        return {
            **self.counters,
            "queue_depth": self.queue.qsize(),
            "running": bool(self.process and self.process.poll() is None),
            "process_exit_code": self.process.poll() if self.process else None,
            "kernel_packet_drops": None,
            "scope": "Metadata output only; collection completeness and capture permissions are not certified.",
        }

    def stop(self):
        self.stop_event.set()
        if self.process and self.process.poll() is None:
            parent = psutil.Process(self.process.pid)
            try:
                children = parent.children(recursive=True)
            except psutil.Error:
                children = []
            for child in children:
                try:
                    child.terminate()
                except psutil.Error:
                    pass
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            for child in children:
                try:
                    if child.is_running():
                        child.kill()
                except psutil.Error:
                    pass
        if self.process:
            self.reader.join(timeout=2)
            self.error_reader.join(timeout=2)


def packet_events(path, identity):
    return read_pcap(path, identity)
