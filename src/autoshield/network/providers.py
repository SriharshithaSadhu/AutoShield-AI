"""TShark metadata provider; never installs drivers or saves packet payloads."""

from collections import deque
import queue, shutil, subprocess, threading, time, uuid, os
import psutil
from .packets import TSHARK_FIELDS, parse_tshark_fields, read_pcap


class MissingCaptureDependency(RuntimeError):
    pass


def tshark_binary():
    """Resolve operator configuration, PATH, or Windows installer registration."""
    configured = os.getenv("AUTOSHIELD_TSHARK")
    if configured:
        if not os.path.isfile(configured):
            raise ValueError("AUTOSHIELD_TSHARK must identify an installed executable")
        return configured
    binary = shutil.which("tshark")
    if binary or os.name != "nt":
        return binary
    import winreg

    for hive in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
        for base in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]:
            try:
                with winreg.OpenKey(hive, base) as root:
                    for i in range(winreg.QueryInfoKey(root)[0]):
                        try:
                            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as key:
                                name = winreg.QueryValueEx(key, "DisplayName")[0]
                                if name.startswith("Wireshark"):
                                    candidate = os.path.join(
                                        winreg.QueryValueEx(key, "InstallLocation")[0],
                                        "tshark.exe",
                                    )
                                    if os.path.isfile(candidate):
                                        return candidate
                        except OSError:
                            continue
            except OSError:
                continue
    return None


def capture_inventory():
    binary = tshark_binary()
    result = {
        "provider": "tshark_fields_v1",
        "binary_available": bool(binary),
        "interfaces": [],
        "status": (
            "dependency_missing"
            if not binary
            else "available_not_started_by_this_probe"
        ),
        "probe_performed_capture": False,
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
    def __init__(
        self,
        interface,
        authorized=False,
        queue_cap=256,
        ports=(),
        tcp_ports=(),
        udp_ports=(),
    ):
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
        if ports and (tcp_ports or udp_ports):
            raise ValueError("Choose generic or protocol-scoped capture ports")
        all_ports = tuple(ports) + tuple(tcp_ports) + tuple(udp_ports)
        if len(all_ports) > 16 or any(
            type(p) is not int or not 1 <= p <= 65535 for p in all_ports
        ):
            raise ValueError("At most 16 explicit capture ports in range 1..65535")
        self.capture_filter = "(ip or ip6)" + (
            " and (" + " or ".join("port " + str(p) for p in sorted(set(ports))) + ")"
            if ports
            else ""
        )
        if tcp_ports or udp_ports:
            parts = [
                proto
                + " and ("
                + " or ".join("port " + str(p) for p in sorted(set(values)))
                + ")"
                for proto, values in [("tcp", tcp_ports), ("udp", udp_ports)]
                if values
            ]
            self.capture_filter = (
                "(ip or ip6) and ("
                + " or ".join("(" + part + ")" for part in parts)
                + ")"
            )
        self.authorized = authorized
        self.queue = queue.Queue(queue_cap)
        self.stop_event = threading.Event()
        self.capture_announced = threading.Event()
        self.process = None
        self.session = str(uuid.uuid4())
        self.counters = {
            "parsed_packets": 0,
            "parse_errors": 0,
            "queue_dropped": 0,
            "stdout_rows": 0,
            "stdout_bytes": 0,
            "parse_ns_total": 0,
            "parse_ns_max": 0,
            "queue_high_water": 0,
            "polled_packets": 0,
            "queue_residence_ns_total": 0,
            "queue_residence_ns_max": 0,
        }
        self.errors = deque(maxlen=8)

    def start(self):
        if not self.authorized:
            raise PermissionError(
                "Explicit --authorize-capture is required for the selected interface"
            )
        binary = tshark_binary()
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
            self.capture_filter,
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
            # Once the owned process is terminated, consume its finite stdout
            # pipe through EOF. A stop request must not abandon buffered rows.
            while True:
                line = self.process.stdout.readline(8193)
                if not line:
                    break
                self.counters["stdout_rows"] += 1
                self.counters["stdout_bytes"] += len(line.encode("utf-8"))
                parse_started = time.perf_counter_ns()
                try:
                    if len(line) > 8192:
                        raise ValueError("Oversized metadata row")
                    packet = parse_tshark_fields(line, self.session)
                    self.counters["parsed_packets"] += 1
                    try:
                        self.queue.put_nowait((packet, time.perf_counter_ns()))
                        self.counters["queue_high_water"] = max(
                            self.counters["queue_high_water"], self.queue.qsize()
                        )
                    except queue.Full:
                        self.counters["queue_dropped"] += 1
                except (ValueError, TypeError, ArithmeticError):
                    self.counters["parse_errors"] += 1
                finally:
                    elapsed = time.perf_counter_ns() - parse_started
                    self.counters["parse_ns_total"] += elapsed
                    self.counters["parse_ns_max"] = max(
                        self.counters["parse_ns_max"], elapsed
                    )

        def stderr():
            while True:
                line = self.process.stderr.readline(1024)
                if not line:
                    break
                self.errors.append(line.strip()[:240])
                if "Capturing on" in line:
                    self.capture_announced.set()

        self.reader = threading.Thread(target=read, daemon=True)
        self.error_reader = threading.Thread(target=stderr, daemon=True)
        self.reader.start()
        self.error_reader.start()

    def poll(self, maximum=64):
        result = []
        for _ in range(maximum):
            try:
                item = self.queue.get_nowait()
                result.append(item)
                elapsed = time.perf_counter_ns() - item[1]
                self.counters["polled_packets"] += 1
                self.counters["queue_residence_ns_total"] += elapsed
                self.counters["queue_residence_ns_max"] = max(
                    self.counters["queue_residence_ns_max"], elapsed
                )
            except queue.Empty:
                break
        return result

    def health(self):
        return {
            **self.counters,
            "queue_depth": self.queue.qsize(),
            "queue_capacity": self.queue.maxsize,
            "running": bool(self.process and self.process.poll() is None),
            "process_exit_code": self.process.poll() if self.process else None,
            "kernel_packet_drops": None,
            "diagnostics": list(self.errors),
            "stop_requested": self.stop_event.is_set(),
            "metadata_reader_finished": bool(getattr(self, "reader", None) and not self.reader.is_alive()),
            "diagnostics_reader_finished": bool(getattr(self, "error_reader", None) and not self.error_reader.is_alive()),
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
            for thread in [
                getattr(self, "reader", None),
                getattr(self, "error_reader", None),
            ]:
                if thread:
                    thread.join(timeout=2)


def packet_events(path, identity):
    return read_pcap(path, identity)
