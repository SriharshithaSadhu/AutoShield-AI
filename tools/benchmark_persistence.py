"""Matched row-wise versus bulk persistence replay, not an IDS accuracy study."""

import argparse, json, uuid, time, statistics, hashlib, struct, datetime
from pathlib import Path
from sqlalchemy import select
from autoshield.platform.catalog import load_runtime
from autoshield.platform.store import connect, Run, Observation
from autoshield.platform.replay import replay
from autoshield.runtime import BehavioralRuntime

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--rows", type=int, default=10000)
    a = p.parse_args()
    if not 1 <= a.rows <= 10000:
        p.error("Bounded to at most 10000 source observations")
    base = load_runtime("flow")
    output = ROOT / "platform_state/persistence_benchmark"
    output.mkdir(parents=True, exist_ok=True)
    records = []
    digests = []

    def factory(_):
        return BehavioralRuntime(base.model, base.method, base.threshold)

    for repeat in range(3):
        for mode in ["rowwise", "bulk"] if repeat % 2 == 0 else ["bulk", "rowwise"]:
            jid = str(uuid.uuid4())
            engine, S = connect("sqlite:///" + str(output / (jid + ".db")))
            with S.begin() as s:
                s.add(Run(id=jid, model="flow", max_rows=a.rows))
            started = time.perf_counter()
            replay(jid, S, a.input, factory, persistence_mode=mode)
            with S() as s:
                run = s.get(Run, jid)
                assert run.state == "completed" and run.processed == a.rows
                digest = hashlib.sha256()
                for score, alert in s.execute(
                    select(Observation.score, Observation.alert)
                    .where(Observation.run_id == jid)
                    .order_by(Observation.ordinal)
                ):
                    digest.update(struct.pack("!d?", score, alert))
                digests.append(digest.hexdigest())
                records.append(
                    dict(
                        repeat=repeat,
                        mode=mode,
                        rows=run.processed,
                        alarms=run.alerts,
                        timings=run.timings,
                    )
                )
            engine.dispose()
    assert len(set(digests)) == 1, "Persistence path changed native predictions"
    summary = {
        m: {
            k: statistics.median(r["timings"][k] for r in records if r["mode"] == m)
            for k in ["wall_ms", "inference_batch_p95_ms", "persistence_batch_p95_ms"]
        }
        for m in ["rowwise", "bulk"]
    }
    out = dict(
        checked_at=datetime.datetime.now().astimezone().isoformat(),
        rows_per_run=a.rows,
        repeats=3,
        source="Previously explored NF-ToN-IoT-v3 chronological prefix; labels ignored",
        summary=summary,
        records=records,
        prediction_sha256=digests[0],
        predictions_identical=True,
        scope="Same frozen flow model and source prefix, fresh SQLite WAL databases, alternating mode order, single benchmark process. The runner generates no dashboard requests; host background load is not isolated. Not live end-to-end latency, a Pi benchmark, or an accuracy comparison.",
    )
    (ROOT / "docs/platform/persistence_benchmark.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    print("Identical predictions in all six runs")


if __name__ == "__main__":
    main()
