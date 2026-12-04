"""Payload-free local socket-table telemetry, NOT packet/flow extraction.

Polling can miss short connections; local endpoint is not flow originator.
No durations, packet/byte counters or IDS features are invented.
"""

from typing import Protocol
from datetime import datetime, timezone
import ipaddress, socket, time, uuid
import psutil
from collections import deque

FIELDS = [
    "observed_at",
    "local_address",
    "remote_address",
    "local_port",
    "remote_port",
    "transport",
    "connection_state",
]


def capability():
    return dict(
        adapter="connection_table_v1",
        observation_unit="socket_state_change",
        fields=FIELDS,
        duration_unit=None,
        byte_counters=False,
        packet_counters=False,
        payload_collection=False,
        direction="OS local/remote endpoint, not initiator/responder or forward/backward flow",
        flow_timeout=None,
        missing_values="Remote endpoint may be absent for listening/unconnected sockets; remains null",
        timestamp="UTC polling observation time; not first/last packet time",
        loss="Polling may miss short connections; OS packet-drop counters unavailable",
        sensor_mode="telemetry_only",
        model_compatibility={
            m: {
                "status": "unsupported_features",
                "verified_feature_equivalence": False,
                "reason": "No completed-flow duration, packet/byte totals, packet sizes, TCP flags or forward/backward exporter semantics.",
            }
            for m in ["nf_physical14", "corrected_cse_march1"]
        },
    )


def interfaces():
    return [
        {"name": "loopback", "scope": "Only local loopback addresses; safe default"}
    ] + [
        {
            "name": n,
            "scope": "Only local addresses assigned to this host interface; explicit operator authorization required",
        }
        for n in psutil.net_if_addrs()
    ]


class SensorAdapter(Protocol):
    def start(self): ...
    def poll(self) -> list[dict]: ...
    def stop(self): ...
    def health(self) -> dict: ...


class ConnectionTableSensor:
    def __init__(self, interface="loopback", state_cap=4096):
        if not isinstance(state_cap, int) or not 1 <= state_cap <= 16384:
            raise ValueError("Invalid state cap")
        self.interface = interface
        self.cap = state_cap
        self.seen = {}
        self.running = False
        self.polls = 0
        self.observations = 0
        self.errors = 0
        self.state_evictions = 0
        self.last_error = None
        self.current = 0
        self.poll_timings = deque(maxlen=256)

    def start(self):
        if self.interface == "loopback":
            self.allowed = None
        else:
            addresses = psutil.net_if_addrs().get(self.interface)
            if addresses is None:
                raise ValueError("Unknown local interface")
            self.allowed = {
                str(ipaddress.ip_address(a.address.split("%")[0]))
                for a in addresses
                if a.family in (socket.AF_INET, socket.AF_INET6)
            }
            if not self.allowed:
                raise ValueError("Interface has no IP addresses")
        self.running = True

    def stop(self):
        self.running = False

    def poll(self):
        if not self.running:
            raise RuntimeError("Sensor is stopped")
        self.polls += 1
        tick = time.perf_counter()
        events = []
        now = datetime.now(timezone.utc).isoformat()
        alive = {}
        try:
            for row in psutil.net_connections(kind="inet"):
                if not row.laddr:
                    continue
                address = str(ipaddress.ip_address(row.laddr.ip.split("%")[0]))
                if (
                    not ipaddress.ip_address(address).is_loopback
                    if self.allowed is None
                    else address not in self.allowed
                ):
                    continue
                remote = (
                    str(ipaddress.ip_address(row.raddr.ip.split("%")[0]))
                    if row.raddr
                    else None
                )
                transport = "tcp" if row.type == socket.SOCK_STREAM else "udp"
                key = (
                    address,
                    row.laddr.port,
                    remote,
                    row.raddr.port if row.raddr else None,
                    transport,
                    row.pid,
                )
                if len(alive) >= self.cap:
                    self.state_evictions += 1
                    continue
                alive[key] = row.status
                if self.seen.get(key) != row.status:
                    events.append(
                        dict(
                            event_id=str(uuid.uuid4()),
                            observed_at=now,
                            local_address=address,
                            remote_address=remote,
                            local_port=row.laddr.port,
                            remote_port=row.raddr.port if row.raddr else None,
                            transport=transport,
                            connection_state=row.status,
                        )
                    )
            self.seen = alive
            self.current = len(alive)
            self.observations += len(events)
            self.last_error = None
        except (psutil.Error, OSError) as exc:
            self.errors += 1
            self.last_error = type(exc).__name__
        self.poll_timings.append((time.perf_counter() - tick) * 1000)
        return events

    def health(self):
        process = psutil.Process()
        return dict(
            collecting=self.running,
            polls=self.polls,
            observed_events=self.observations,
            current_sockets=self.current,
            collection_errors=self.errors,
            state_evictions=self.state_evictions,
            last_error=self.last_error,
            rss_bytes=process.memory_info().rss,
            process_cpu_s=sum(process.cpu_times()[:2]),
            packet_drops=None,
            poll_p95_ms=(
                sorted(self.poll_timings)[int(0.95 * (len(self.poll_timings) - 1))]
                if self.poll_timings
                else None
            ),
            model_version=None,
            mode="telemetry_only",
        )
