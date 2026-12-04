"""Actual-device runtime preflight using explicitly fabricated benchmark records.

Checks bundled artifact hashes/loading and bounded inference. This is not live
traffic, detection quality, exporter equivalence or resource qualification.
"""

import argparse, datetime, json, platform, time
from pathlib import Path
import numpy as np, psutil
from autoshield.platform.catalog import catalog, load_runtime
from autoshield.runtime import CompletedFlow
from autoshield.features import transform
from autoshield.runtime import RAW_FIELDS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=["flow", "hybrid"], default="flow")
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--output", type=Path)
    a = parser.parse_args()
    if not 50 <= a.iterations <= 5000:
        parser.error("iterations must be 50..5000")
    runtime = load_runtime(a.model)
    process = psutil.Process()
    timings = []
    features = []
    raw = (6, 10, 2, 1, 120, 60, 0, 0, 60, 60, 18)
    for i in range(50):
        runtime.score_batch([CompletedFlow(i, 1, 2, 80, raw)])
    cpu0 = sum(process.cpu_times()[:2])
    start = time.perf_counter()
    for i in range(a.iterations):
        record = CompletedFlow(50 + i, 1, 2, 80, raw)
        t = time.perf_counter()
        out = runtime.score_batch([record])
        timings.append((time.perf_counter() - t) * 1000)
        assert np.isfinite(out["scores"]).all()
        t = time.perf_counter()
        transform(np.array([raw], dtype=np.float32), list(RAW_FIELDS), "physical14")
        features.append((time.perf_counter() - t) * 1000)
    elapsed = time.perf_counter() - start
    memory = process.memory_info()
    peak = getattr(memory, "peak_wset", None)
    if peak is None:
        import resource, sys

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
            1 if sys.platform == "darwin" else 1024
        )
    result = dict(
        recorded_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        hardware=platform.platform(),
        architecture=platform.machine(),
        model=a.model,
        model_sha256=next(m["sha256"] for m in catalog() if m["id"] == a.model),
        iterations=a.iterations,
        warmup=50,
        single_record_runtime_p95_ms=float(np.quantile(timings, 0.95)),
        physical14_transform_only_p95_ms=float(np.quantile(features, 0.95)),
        combined_benchmark_observations_per_s=a.iterations / elapsed,
        process_cpu_core_percent=(sum(process.cpu_times()[:2]) - cpu0) / elapsed * 100,
        rss_bytes=memory.rss,
        os_peak_working_set_bytes=peak,
        scope="Engineering benchmark records only; includes runtime plus a separately repeated physical14 transform in combined throughput. Not representative traffic, full sensor throughput, detection accuracy, live alert latency or Pi evidence unless actually executed on a Pi.",
    )
    text = json.dumps(result, indent=2)
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
