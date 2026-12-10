"""Matched single-source state-cap audit. No timeout/admission changes or labels."""

from pathlib import Path
from collections import Counter, defaultdict
import argparse, json, os, subprocess, sys, threading, time, hashlib
import psutil
from autoshield.network.flows import FlowEngine
from autoshield.network.packets import read_pcap
from autoshield.network.native import transform
from autoshield.network.windows import WindowEngine, transform as window_features


def worker(source, cap, with_windows=False):
    if not 1 <= cap <= 16384:
        raise ValueError("State cap must be 1..16384")
    process = psutil.Process()
    baseline = process.memory_info().rss
    peak = [baseline]
    done = threading.Event()

    def sample():
        while not done.wait(0.01):
            peak[0] = max(peak[0], process.memory_info().rss)

    watcher = threading.Thread(target=sample)
    watcher.start()
    started = time.perf_counter()
    cpu = process.cpu_times()
    engine = FlowEngine(max_flows=cap)
    reasons = Counter()
    bins = defaultdict(Counter)
    durations = []
    packet_sum = eligible = 0
    origin = None
    max_occupancy = 0
    windows = WindowEngine("pressure-audit") if with_windows else None
    window_counts = Counter()
    window_digest = hashlib.sha256()

    def export_windows(rows):
        for row in rows:
            window_counts["summaries"] += 1
            window_counts["partial" if row["partial"] else "complete"] += 1
            window_counts["accounted_ip_packets"] += row["packet_count"]
            window_counts["reporting_flow_evictions"] += row["flow_evictions"] > 0
            try:
                features = window_features(row)
                window_counts["feature_computable"] += 1
            except ValueError:
                features = None
            window_digest.update(
                json.dumps([row["window_id"], features], sort_keys=True).encode()
            )

    def exports(rows, index):
        nonlocal packet_sum, eligible
        for row in rows:
            reasons[row["termination"]] += 1
            packet_sum += row["forward_packets"] + row["backward_packets"]
            durations.append(row["duration_ns"] / 1e9)
            bins[index]["exports"] += 1
            try:
                transform(row)
                eligible += 1
            except ValueError:
                pass

    try:
        for packet in read_pcap(source, "state-audit", 1000000):
            if origin is None:
                origin = packet.time_ns
            index = (packet.time_ns - origin) // 1000000000
            before = len(engine.flows)
            old_evictions = engine.counters["capacity_evictions"]
            rows = engine.observe(packet)
            created = len(engine.flows) - before + len(rows)
            exports(rows, index)
            if windows:
                export_windows(
                    windows.observe(
                        packet,
                        created,
                        engine.counters["capacity_evictions"] - old_evictions,
                    )
                )
            bins[index]["packets"] += 1
            bins[index]["new_segments"] += created
            bins[index]["occupancy_sum"] += len(engine.flows)
            bins[index]["peak_occupancy"] = max(
                bins[index]["peak_occupancy"], len(engine.flows)
            )
            max_occupancy = max(max_occupancy, len(engine.flows))
        exports(engine.finish(), index if origin is not None else 0)
        if windows:
            export_windows(windows.finish())
    finally:
        done.set()
        watcher.join()
        peak[0] = max(peak[0], process.memory_info().rss)
    durations.sort()

    def q(f):
        return (
            durations[min(len(durations) - 1, int((len(durations) - 1) * f))]
            if durations
            else None
        )

    total = sum(reasons.values())
    partial = sum(
        reasons[k] for k in ("capacity_eviction", "capture_end", "active_timeout")
    )
    return {
        "window_feature_sha256": window_digest.hexdigest(),
        "window_counts": dict(window_counts),
        "window_engine": dict(windows.counters) if windows else None,
        "cap": cap,
        "pid": os.getpid(),
        "wall_s": time.perf_counter() - started,
        "cpu_s": process.cpu_times().user
        + process.cpu_times().system
        - cpu.user
        - cpu.system,
        "rss_baseline_bytes": baseline,
        "sampled_peak_rss_bytes": peak[0],
        "sampled_rss_increase_bytes": peak[0] - baseline,
        "peak_active_flows": max_occupancy,
        "reasons": dict(reasons),
        "exported_segments": total,
        "partial_segments": partial,
        "partial_share_of_segments": partial / total if total else None,
        "native16_eligible": eligible,
        "exported_packet_sum": packet_sum,
        "engine": engine.counters,
        "packet_accounting_matches": packet_sum
        == engine.counters["packets"]
        - engine.counters["unsupported"]
        - engine.counters["late_packets"],
        "observed_segment_duration_s": {"p50": q(0.5), "p95": q(0.95), "max": q(1)},
        "time_bins": [
            {
                "relative_second": i,
                **dict(b),
                "packet_weighted_mean_occupancy": (
                    b["occupancy_sum"] / b["packets"] if b["packets"] else None
                ),
            }
            for i, b in sorted(bins.items())
        ],
        "scope": "Actual current-process RSS sampled at 10ms; includes parser/runtime and flow state, excludes network/API. Observed segment duration is not true connection lifetime. No artificial EOF timeout.",
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", type=Path, required=True)
    p.add_argument("--worker-cap", type=int)
    p.add_argument("--with-windows", action="store_true")
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    if a.worker_cap:
        print(json.dumps(worker(a.pcap, a.worker_cap, a.with_windows)))
        raise SystemExit

    def file_hash(path):
        h = hashlib.sha256()
        with Path(path).open("rb") as source:
            for block in iter(lambda: source.read(1024**2), b""):
                h.update(block)
        return h.hexdigest()

    runs = []
    for cap in (1024, 4096, 16384):
        r = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--pcap",
                str(a.pcap.resolve()),
                "--worker-cap",
                str(cap),
            ]
            + (["--with-windows"] if a.with_windows else []),
            capture_output=True,
            text=True,
            check=True,
            timeout=90,
        )
        runs.append(json.loads(r.stdout))
    result = {
        "source_sha256": file_hash(a.pcap),
        "configuration": {
            "idle_s": 30,
            "active_s": 120,
            "reorder_s": 2,
            "fin_grace_s": 2,
        },
        "runs": runs,
        "no_training_or_admission_changes": True,
        "window_features_identical_across_caps": (
            len({r["window_feature_sha256"] for r in runs}) == 1
            if a.with_windows
            else None
        ),
        "packet_accounting_passed_all_caps": all(
            r["packet_accounting_matches"] for r in runs
        ),
    }
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
