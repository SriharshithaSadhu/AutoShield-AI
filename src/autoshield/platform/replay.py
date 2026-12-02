"""Bounded historical replay using existing native inference and persistent events."""

import csv, ipaddress, time
from pathlib import Path
import numpy as np
from autoshield.runtime import CompletedFlow, RAW_FIELDS
from .store import Run, Observation, Audit
from .catalog import load_runtime
from sqlalchemy import insert
from .profiles import nf_records, cse_records

REQUIRED = {
    "FLOW_END_MILLISECONDS",
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "L4_DST_PORT",
    *RAW_FIELDS,
}


def replay(
    run_id,
    session_factory,
    path: Path,
    runtime_factory=load_runtime,
    persistence_mode="bulk",
    profile="nf",
    profile_sha256=None,
    version_identity=None,
):
    started = time.perf_counter()
    batch_times = []
    transaction_times = []
    batch = []
    ordinal = 0
    import psutil

    process = psutil.Process()
    peak_rss = process.memory_info().rss
    cpu_start = time.process_time()
    try:
        with session_factory.begin() as s:
            run = s.get(Run, run_id)
            run.state = "running"
            model = run.model
            limit = run.max_rows
            s.add(
                Audit(
                    kind="replay_started",
                    detail={
                        "run_id": run_id,
                        "mode": "historical_replay",
                        "model": model,
                    },
                )
            )
        runtime = runtime_factory(model)

        def flush():
            nonlocal batch, ordinal, peak_rss
            if not batch:
                return
            inference_start = time.perf_counter()
            result = runtime.score_batch([x[0] for x in batch])
            batch_times.append((time.perf_counter() - inference_start) * 1000)
            persistence_start = time.perf_counter()
            with session_factory.begin() as s:
                pending = []
                for (record, source, destination), score, alert in zip(
                    batch, result["scores"], result["alerts"]
                ):
                    pending.append(
                        dict(
                            run_id=run_id,
                            ordinal=ordinal,
                            arrival_ms=record.arrival_ms,
                            source=source,
                            destination=destination,
                            port=record.destination_port,
                            protocol=int(record.raw[0]),
                            score=float(score),
                            alert=bool(alert),
                            model=model,
                        )
                    )
                    ordinal += 1
                if persistence_mode == "bulk":
                    s.execute(insert(Observation), pending)
                elif persistence_mode == "rowwise":
                    s.add_all([Observation(**row) for row in pending])
                else:
                    raise ValueError("Unknown internal persistence mode")
                run = s.get(Run, run_id)
                run.processed = ordinal
                run.alerts += int(result["alerts"].sum())
            transaction_times.append((time.perf_counter() - persistence_start) * 1000)
            peak_rss = max(peak_rss, process.memory_info().rss)
            batch = []

        if profile not in ["nf", "corrected_cse_march1"]:
            raise ValueError("Unknown replay profile")
        from itertools import islice

        reader = (
            nf_records(path) if profile == "nf" else cse_records(path, profile_sha256)
        )
        try:
            for record, source_name, destination_name in islice(reader, limit):
                if batch and record.arrival_ms - batch[0][0].arrival_ms >= 1000:
                    flush()
                batch.append((record, source_name, destination_name))
                if len(batch) >= 1000:
                    flush()
            flush()
        finally:
            reader.close()
        with session_factory.begin() as s:
            run = s.get(Run, run_id)
            run.state = "completed"
            from .evidence import environment_id

            info = process.memory_info()
            os_peak = getattr(info, "peak_wset", None)
            if os_peak is None:
                try:
                    import resource, sys

                    os_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
                        1 if sys.platform == "darwin" else 1024
                    )
                except ImportError:
                    pass
            run.timings = dict(
                wall_ms=(time.perf_counter() - started) * 1000,
                inference_batch_p95_ms=(
                    float(np.quantile(batch_times, 0.95)) if batch_times else None
                ),
                persistence_batch_p95_ms=(
                    float(np.quantile(transaction_times, 0.95))
                    if transaction_times
                    else None
                ),
                batches=len(batch_times),
                persistence_mode=persistence_mode,
                telemetry_profile=profile,
                version_identity=version_identity,
                sampled_peak_rss_bytes=peak_rss,
                os_process_peak_rss_bytes=os_peak,
                environment_id=environment_id(),
                process_cpu_s=time.process_time() - cpu_start,
                scope="Desktop accelerated offline replay: extraction/native inference and SQL commit measured separately. Excludes collector IO and browser delivery. No live latency or one-second guarantee.",
            )
            s.add(
                Audit(
                    kind="replay_completed",
                    detail={
                        "run_id": run_id,
                        "rows": run.processed,
                        "alerts": run.alerts,
                        "mode": "historical_replay",
                    },
                )
            )
    except Exception as exc:
        import logging

        logging.getLogger(__name__).exception("Replay %s failed", run_id)
        with session_factory.begin() as s:
            run = s.get(Run, run_id)
            run.state = "failed"
            run.error = f"{type(exc).__name__}: invalid source or replay failure; inspect local server log."
            s.add(
                Audit(
                    kind="replay_failed",
                    detail={"run_id": run_id, "error_type": type(exc).__name__},
                )
            )
    # Already committed batches remain visible with a failed-run state. Never
    # pretend a partial run completed; never silently reorder incoming records.
