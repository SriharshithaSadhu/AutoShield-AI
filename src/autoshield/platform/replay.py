"""Bounded historical replay using existing native inference and persistent events."""

import csv, ipaddress, time
from pathlib import Path
import numpy as np
from autoshield.runtime import CompletedFlow, RAW_FIELDS
from .store import Run, Observation, Audit
from .catalog import load_runtime
from sqlalchemy import insert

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
):
    started = time.perf_counter()
    batch_times = []
    transaction_times = []
    batch = []
    ordinal = 0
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
            nonlocal batch, ordinal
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
            batch = []

        with path.open(newline="", encoding="utf-8-sig") as source:
            reader = csv.DictReader(source)
            missing = REQUIRED - set(reader.fieldnames or [])
            if missing:
                raise ValueError(
                    "Missing required flow fields: " + ", ".join(sorted(missing))
                )
            for i, row in enumerate(reader):
                if i >= limit:
                    break
                record = CompletedFlow(
                    int(row["FLOW_END_MILLISECONDS"]),
                    int(ipaddress.IPv4Address(row["IPV4_SRC_ADDR"])),
                    int(ipaddress.IPv4Address(row["IPV4_DST_ADDR"])),
                    int(row["L4_DST_PORT"]),
                    tuple(float(row[k]) for k in RAW_FIELDS),
                )
                if batch and record.arrival_ms - batch[0][0].arrival_ms >= 1000:
                    flush()
                batch.append((record, row["IPV4_SRC_ADDR"], row["IPV4_DST_ADDR"]))
                if len(batch) >= 1000:
                    flush()
            flush()
        with session_factory.begin() as s:
            run = s.get(Run, run_id)
            run.state = "completed"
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
