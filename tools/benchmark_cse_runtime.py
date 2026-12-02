"""Measure batch-one service for the fixed CSE historical runtime on this host."""

from pathlib import Path
import argparse, json, time, datetime, hashlib, platform
import numpy as np
from autoshield.platform.catalog import ROOT, load_runtime
from autoshield.platform.profiles import CseFlow, file_hash
from autoshield.platform.evidence import environment_id


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    a = p.parse_args()
    proof = json.loads((a.directory / "manifest.json").read_text())
    for name in ["features.npy", "completion_ns.npy", "evaluation_metadata.npy"]:
        assert file_hash(a.directory / name) == proof["files"][name]
    x = np.load(a.directory / "features.npy", mmap_mode="r")
    t = np.load(a.directory / "completion_ns.npy", mmap_mode="r")
    m = np.load(a.directory / "evaluation_metadata.npy", mmap_mode="r")
    ids = np.linspace(0, proof["evaluation_rows"] - 1, 3000, dtype=int)
    absolute = ids + proof["evaluation_start"]
    values = np.asarray(x[absolute])
    times = np.asarray(t[absolute])
    meta = np.asarray(m[ids])
    runtime = load_runtime("cse_march1")
    latency = []
    for i in range(len(ids)):
        started = time.perf_counter_ns()
        r = CseFlow(
            int(times[i]),
            int(meta[i]["source"]),
            int(meta[i]["destination"]),
            int(meta[i]["port"]),
            tuple(values[i]),
        )
        runtime.score_batch([r])
        elapsed = (time.perf_counter_ns() - started) / 1e6
        if i >= 500:
            latency.append(elapsed)
    out = dict(
        completed_at=datetime.datetime.now().astimezone().isoformat(),
        model_sha256=proof["model_sha256"],
        environment_id=environment_id(),
        hardware=platform.platform(),
        processor=platform.processor(),
        warmup=500,
        measured=2500,
        service_ms={
            name: float(np.quantile(latency, q))
            for name, q in [("p50", 0.5), ("p95", 0.95), ("p99", 0.99)]
        },
        source_sha256=proof["source_sha256"],
        scope="Fixed evenly spaced historical evaluation observations, completed records already in memory. Record construction, validation, native inference and threshold measured; no collector, exporter, SQL, network or browser IO. Desktop only; finite measured workload, no future latency guarantee.",
    )
    (ROOT / "docs/platform/cse_service_benchmark.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
