"""Explicit, incompatible telemetry contracts for NF and corrected CSE replay."""

from dataclasses import dataclass
from pathlib import Path
import csv, hashlib, ipaddress, json, math
import numpy as np
from autoshield.runtime import CompletedFlow, RAW_FIELDS

CSE_FIELDS = (
    "Protocol",
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Total Length of Fwd Packet",
    "Total Length of Bwd Packet",
)
NF_REQUIRED = {
    "FLOW_END_MILLISECONDS",
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "L4_DST_PORT",
    *RAW_FIELDS,
}


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


@dataclass(frozen=True)
class CseFlow:
    arrival_ns: int
    source: int
    destination: int
    destination_port: int
    raw: tuple

    @property
    def arrival_ms(self):
        return self.arrival_ns // 1000000

    @property
    def protocol(self):
        return int(self.raw[0])

    def validate(self):
        if not isinstance(self.arrival_ns, (int, np.integer)) or self.arrival_ns < 0:
            raise ValueError("Nonnegative integer completion timestamp required")
        if (
            any(
                not isinstance(v, (int, np.integer)) or not 0 <= v <= 4294967295
                for v in (self.source, self.destination)
            )
            or not isinstance(self.destination_port, (int, np.integer))
            or not 0 <= self.destination_port <= 65535
        ):
            raise ValueError("Invalid endpoint metadata")
        if len(self.raw) != 6 or any(
            not math.isfinite(v) or v < 0 or v > np.iinfo(np.int64).max or int(v) != v
            for v in self.raw
        ):
            raise ValueError(
                "Corrected CSE requires six observed nonnegative integer fields"
            )
        if not 0 <= self.raw[0] <= 255:
            raise ValueError("Protocol out of range")


class CseRuntime:
    def __init__(self, model, threshold):
        if not math.isfinite(threshold):
            raise ValueError("Finite threshold required")
        self.model = model
        self.threshold = float(threshold)
        self.last = None

    def score_batch(self, records):
        if not records:
            return dict(scores=np.empty(0), alerts=np.empty(0, bool))
        if len(records) > 1000:
            raise ValueError("Bounded batch exceeds 1000")
        last = self.last
        for r in records:
            if not isinstance(r, CseFlow):
                raise ValueError("Incompatible telemetry schema")
            r.validate()
            if last is not None and r.arrival_ns < last:
                raise ValueError("Completion ordering violation")
            last = r.arrival_ns
        x = np.asarray([r.raw for r in records], dtype=np.int64)
        s = self.model.booster_.predict(np.ascontiguousarray(x), num_threads=1)
        self.last = last
        return dict(scores=s, alerts=s > self.threshold)


def nf_records(path):
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        missing = NF_REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError(
                "Missing required flow fields: " + ", ".join(sorted(missing))
            )
        for row in reader:
            r = CompletedFlow(
                int(row["FLOW_END_MILLISECONDS"]),
                int(ipaddress.IPv4Address(row["IPV4_SRC_ADDR"])),
                int(ipaddress.IPv4Address(row["IPV4_DST_ADDR"])),
                int(row["L4_DST_PORT"]),
                tuple(float(row[k]) for k in RAW_FIELDS),
            )
            yield r, row["IPV4_SRC_ADDR"], row["IPV4_DST_ADDR"]


def cse_records(directory, expected_model_sha256):
    proof = json.loads((directory / "manifest.json").read_text())
    if (
        tuple(proof["features"]) != CSE_FIELDS
        or proof["model_sha256"] != expected_model_sha256
        or proof["source_sha256"]
        != "55b29d7b05cbe04192d31bdfe23e6c900c40d2497e26b21916e85c3cd64fc9e8"
    ):
        raise ValueError("Incompatible historical profile/cache")
    # Inference never opens labels, reference predictions or family arrays.
    for name in ["features.npy", "completion_ns.npy", "evaluation_metadata.npy"]:
        if file_hash(directory / name) != proof["files"][name]:
            raise ValueError("Replay cache integrity failure")
    x = np.load(directory / "features.npy", mmap_mode="r", allow_pickle=False)
    t = np.load(directory / "completion_ns.npy", mmap_mode="r", allow_pickle=False)
    m = np.load(
        directory / "evaluation_metadata.npy", mmap_mode="r", allow_pickle=False
    )
    start = proof["evaluation_start"]
    if (
        len(m) != proof["evaluation_rows"]
        or len(t) != len(x)
        or len(x) - start != len(m)
        or x.shape[1] != 6
    ):
        raise ValueError("Historical evaluation partition mismatch")
    for i, meta in enumerate(m):
        source = (
            str(ipaddress.IPv4Address(int(meta["source"])))
            if meta["source_valid"]
            else "Unavailable"
        )
        destination = (
            str(ipaddress.IPv4Address(int(meta["destination"])))
            if meta["destination_valid"]
            else "Unavailable"
        )
        yield CseFlow(
            int(t[start + i]),
            int(meta["source"]),
            int(meta["destination"]),
            int(meta["port"]),
            tuple(x[start + i]),
        ), source, destination
