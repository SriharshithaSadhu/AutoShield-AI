"""Full historical evaluation through the actual application replay/persistence API."""

from pathlib import Path
import argparse, datetime, json, secrets, threading, time, uuid
import numpy as np
from sqlalchemy import select
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.platform.store import Observation
from autoshield.platform.evidence_sources import schema_for

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    a = p.parse_args()
    proof = json.loads((a.directory / "manifest.json").read_text())
    n = proof["evaluation_rows"]
    start = proof["evaluation_start"]
    state = ROOT / "platform_state"
    state.mkdir(exist_ok=True)
    db = state / ("cse-full-" + uuid.uuid4().hex + ".db")
    token = secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + token}
    stop = threading.Event()
    wall = time.perf_counter()
    app = create_app(
        "sqlite:///" + str(db), token, cse_directory=a.directory, max_replay_rows=n
    )

    def monitor():
        import sqlite3

        while not stop.wait(10):
            try:
                with sqlite3.connect(db) as c:
                    row = c.execute(
                        "select state,processed,alerts from runs order by created desc limit 1"
                    ).fetchone()
                print("Full application replay", row, flush=True)
            except sqlite3.Error:
                pass

    threading.Thread(target=monitor, daemon=True).start()
    try:
        with TestClient(app) as c:
            response = c.post(
                "/api/replays",
                headers=headers,
                json={"model": "cse_march1", "max_rows": n},
            )
            assert response.status_code == 202, response.text
            jid = response.json()["id"]
            overview = c.get("/api/overview", headers=headers).json()
            run = next(r for r in overview["runs"] if r["id"] == jid)
            assert run["state"] == "completed" and run["processed"] == n, run
            # Ground truth and reference outputs become available to this
            # verifier only after the prediction/persistence run completes.
            labels = np.load(a.directory / "labels.npy", mmap_mode="r")[start:]
            reference = np.load(a.directory / "reference_scores.npy", mmap_mode="r")
            family = np.load(a.directory / "evaluation_family.npy", mmap_mode="r")
            offsets = np.load(a.directory / "chunk_offsets.npy", mmap_mode="r")
            fp = tp = b = attacks = seen = 0
            maximum_error = 0.0
            families = {}
            chunks = {}
            with app.state.sessions() as s:
                result = s.execute(
                    select(Observation.score, Observation.alert)
                    .where(Observation.run_id == jid)
                    .order_by(Observation.id)
                ).yield_per(20000)
                for batch in result.partitions(20000):
                    score = np.array([r[0] for r in batch])
                    alarm = np.array([r[1] for r in batch], bool)
                    sl = slice(seen, seen + len(batch))
                    yy = labels[sl]
                    ff = family[sl]
                    error = float(np.abs(score - reference[sl]).max())
                    maximum_error = max(maximum_error, error)
                    assert error == 0
                    np.testing.assert_array_equal(
                        alarm, reference[sl] > proof["threshold"]
                    )
                    b += int((yy == 0).sum())
                    attacks += int((yy == 1).sum())
                    fp += int(alarm[yy == 0].sum())
                    tp += int(alarm[yy == 1].sum())
                    for f in np.unique(ff[yy == 1]):
                        v = families.setdefault(
                            proof["families"][str(f)], dict(attacks=0, tp=0)
                        )
                        mask = (ff == f) & (yy == 1)
                        v["attacks"] += int(mask.sum())
                        v["tp"] += int(alarm[mask].sum())
                    ids = (
                        np.searchsorted(
                            offsets,
                            np.arange(start + seen, start + seen + len(batch)),
                            side="right",
                        )
                        - 1
                    )
                    for chunk in np.unique(ids):
                        mask = ids == chunk
                        v = chunks.setdefault(
                            int(chunk), dict(benign=0, attacks=0, fp=0, tp=0)
                        )
                        v["benign"] += int((mask & (yy == 0)).sum())
                        v["attacks"] += int((mask & (yy == 1)).sum())
                        v["fp"] += int((mask & alarm & (yy == 0)).sum())
                        v["tp"] += int((mask & alarm & (yy == 1)).sum())
                    seen += len(batch)
            expected = proof["historical_metrics"]
            assert (seen, fp, tp, b, attacks) == (
                n,
                expected["fp"],
                expected["tp"],
                expected["benign"],
                expected["attacks"],
            )
            for v in families.values():
                v["recall"] = v["tp"] / v["attacks"]
            metrics = dict(
                rows=seen,
                benign=b,
                attacks=attacks,
                fp=fp,
                tp=tp,
                recall=tp / attacks,
                fpr=fp / b,
                precision=tp / (tp + fp),
                f1=2 * tp / (2 * tp + fp + attacks - tp),
                worst_chunk_fpr=max(
                    v["fp"] / v["benign"] for v in chunks.values() if v["benign"]
                ),
                family=families,
            )
            assert metrics["worst_chunk_fpr"] == expected["worst_chunk_fpr"]
            timing = run["timings"]
            prolonged = timing["wall_ms"] / 1000 > 600 + 100 * timing["process_cpu_s"]
            out = dict(
                completed_at=datetime.datetime.now().astimezone().isoformat(),
                model_sha256=proof["model_sha256"],
                historical_reconstruction_scope=proof["reconstruction"],
                source_sha256=proof["source_sha256"],
                capture_rows=proof["capture_rows"],
                evaluation_start=start,
                metrics=metrics,
                prediction_equivalence=dict(
                    rows=seen,
                    maximum_score_error=maximum_error,
                    decisions_match=True,
                    threshold=proof["threshold"],
                    schema_sha256=schema_for("cse_core6").fingerprint(),
                    reference="Reconstructed fixed historical sklearn predict_proba scorer; historical original per-chunk confusion counts reproduced.",
                ),
                application_run=run,
                wall_s=time.perf_counter() - wall,
                timing_qualification={
                    "usable_for_active_throughput": not prolonged,
                    "reason": (
                        "Prolonged elapsed/process-CPU disparity: investigate host/session interruption; prediction equivalence is unaffected."
                        if prolonged
                        else "Measured offline elapsed time only; host load is not controlled and no live deadline is guaranteed."
                    ),
                },
                scope="New application-level measurement on the previously evaluated March 1 same-capture evaluation third. Not independent/live/Pi validation. Labels opened only after replay completion.",
            )
            (ROOT / "docs/platform/cse_application_validation.json").write_text(
                json.dumps(out, indent=2), encoding="utf-8"
            )
            print(json.dumps(out, indent=2), flush=True)
    finally:
        stop.set()


if __name__ == "__main__":
    main()
