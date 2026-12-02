"""Reconstruct one fixed historical CSE detector and verify its recorded result.

No hyperparameter/threshold tuning and no new model search. The original runner
did not persist weights. Source data and extracted replay arrays stay private.
"""

from pathlib import Path
from functools import lru_cache
import argparse, ast, datetime, hashlib, ipaddress, json, shutil, time, zipfile
import numpy as np, pandas as pd, joblib
from lightgbm import LGBMClassifier
from scipy.stats import binom
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
FIELDS = [
    "Protocol",
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Total Length of Fwd Packet",
    "Total Length of Bwd Packet",
]


def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


@lru_cache(maxsize=8192)
def address(s):
    try:
        return int(ipaddress.IPv4Address(s)), True
    except ipaddress.AddressValueError:
        return 0, False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    a = parser.parse_args()
    start = time.perf_counter()
    r = a.research_root.resolve()
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = r / "data/cse_corrected/Thursday-01-03-2018.csv"
    cache = r / "data/cse_corrected/replay_core6_Thursday-01-03-2018"
    audit = json.loads(
        (
            r / "results/corrected_cse_gate/Thursday-01-03-2018.csv.full_audit.json"
        ).read_text()
    )
    source_hash = sha(source)
    assert (
        source_hash == audit["provenance"]["sha256"]
        and source.stat().st_size == audit["provenance"]["bytes"]
    )
    original = json.loads(
        (
            r / "results/corrected_cse_gate/march1_frozen_protocol_delay4.json"
        ).read_text()
    )
    expected = original["summary"]["frozen"]
    with zipfile.ZipFile(cache / "stream.npz") as z:
        for name in [
            "features.npy",
            "labels.npy",
            "completion_ns.npy",
            "source_row.npy",
            "chunk_offsets.npy",
        ]:
            with z.open(name) as src, (out / name).open("wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
    x = np.load(out / "features.npy", mmap_mode="r")
    y = np.load(out / "labels.npy", mmap_mode="r")
    times = np.load(out / "completion_ns.npy", mmap_mode="r")
    order = np.load(out / "source_row.npy", mmap_mode="r")
    offsets = np.load(out / "chunk_offsets.npy", mmap_mode="r")
    chunks = len(offsets) - 1
    train_end = int(offsets[chunks // 3])
    eval_start = int(offsets[2 * chunks // 3])
    n = len(y) - eval_start
    assert (
        len(y) == 6551401
        and n == expected["benign"] + expected["attacks"]
        and x.shape == (6551401, 6)
    )
    benign = np.flatnonzero(y[:train_end] == 0)
    sample = np.random.default_rng(42).choice(
        benign, min(100000, len(benign)), replace=False
    )
    train = np.sort(np.r_[sample, np.flatnonzero(y[:train_end] == 1)])
    model = LGBMClassifier(
        n_estimators=60, num_leaves=15, random_state=42, n_jobs=1, verbosity=-1
    ).fit(x[train], y[train])
    # Execute only the audited pure threshold function; importing the old runner
    # would execute its other experiments or import unrelated model banks.
    threshold_source = r / "run_tolerance_threshold_audit.py"
    tree = ast.parse(threshold_source.read_text())
    node = next(
        v
        for v in tree.body
        if isinstance(v, ast.FunctionDef) and v.name == "tolerance_threshold"
    )
    env = {"np": np, "binom": binom}
    exec(
        compile(
            ast.Module(body=[node], type_ignores=[]), str(threshold_source), "exec"
        ),
        env,
    )
    cal_scores = []
    for left in range(train_end, eval_start, 50000):
        right = min(left + 50000, eval_start)
        mask = y[left:right] == 0
        cal_scores.append(model.predict_proba(x[left:right][mask])[:, 1])
    calibration = np.concatenate(cal_scores)
    cut = env["tolerance_threshold"](calibration, 0.001, 0.05)
    threshold = cut["threshold"]
    assert threshold is not None
    reference = np.lib.format.open_memmap(
        out / "reference_scores.npy", mode="w+", dtype="float64", shape=(n,)
    )
    fp = tp = 0
    per_chunk = []
    for i in range(2 * chunks // 3, chunks):
        lo, hi = map(int, offsets[i : i + 2])
        s = model.predict_proba(x[lo:hi])[:, 1]
        reference[lo - eval_start : hi - eval_start] = s
        p = s > threshold
        yy = y[lo:hi]
        b = int((yy == 0).sum())
        aa = int((yy == 1).sum())
        ff = int(p[yy == 0].sum())
        tt = int(p[yy == 1].sum())
        fp += ff
        tp += tt
        per_chunk.append({"chunk": i, "benign": b, "attacks": aa, "fp": ff, "tp": tt})
    reference.flush()
    assert fp == expected["fp"] and tp == expected["tp"]
    assert per_chunk == original["chunks"]["frozen"]
    model_path = ROOT / "models/cse_march1.joblib"
    joblib.dump(model, model_path, compress=0)
    frozen = joblib.load(model_path)
    max_error = 0.0
    for left in range(eval_start, len(y), 1000):
        right = min(left + 1000, len(y))
        actual = frozen.booster_.predict(
            np.ascontiguousarray(x[left:right]), num_threads=1
        )
        max_error = max(
            max_error,
            float(
                np.max(
                    np.abs(actual - reference[left - eval_start : right - eval_start])
                )
            ),
        )
    assert max_error == 0
    print(
        "Historical counts and native-score parity verified; extracting alert metadata",
        flush=True,
    )
    # Metadata/labels never enter predictors. Recover event identities through
    # the exact source-row permutation, not an approximate flow join.
    inverse = np.full(len(y), -1, np.int32)
    inverse[order[eval_start:]] = np.arange(n, dtype=np.int32)
    metadata = np.lib.format.open_memmap(
        out / "evaluation_metadata.npy",
        mode="w+",
        dtype=[
            ("source", "u4"),
            ("destination", "u4"),
            ("source_valid", "?"),
            ("destination_valid", "?"),
            ("port", "u2"),
        ],
        shape=(n,),
    )
    family_array = np.lib.format.open_memmap(
        out / "evaluation_family.npy", mode="w+", dtype="u1", shape=(n,)
    )
    families = {"BENIGN": 0}
    raw_offset = 0
    matched = 0
    columns = FIELDS + [
        "Src IP",
        "Dst IP",
        "Dst Port",
        "Timestamp",
        "Label",
        "Attempted Category",
    ]
    for frame in pd.read_csv(
        source, usecols=columns, chunksize=100000, dtype={f: "int64" for f in FIELDS}
    ):
        positions = inverse[raw_offset : raw_offset + len(frame)]
        keep = positions >= 0
        ix = positions[keep]
        f = frame.loc[keep]
        if len(ix):
            np.testing.assert_array_equal(f[FIELDS].to_numpy(), x[eval_start + ix])
            yy = (
                f.Label.str.strip().str.casefold().ne("benign")
                & f["Attempted Category"].eq(-1)
            ).to_numpy(np.uint8)
            np.testing.assert_array_equal(yy, y[eval_start + ix])
            completion = (
                (
                    pd.to_datetime(f.Timestamp, format="mixed")
                    + pd.to_timedelta(f["Flow Duration"], unit="us")
                )
                .to_numpy(dtype="datetime64[ns]")
                .astype("int64")
            )
            np.testing.assert_array_equal(completion, times[eval_start + ix])
            sources = [address(str(v)) for v in f["Src IP"]]
            destinations = [address(str(v)) for v in f["Dst IP"]]
            for field, values in [
                ("source", [v[0] for v in sources]),
                ("source_valid", [v[1] for v in sources]),
                ("destination", [v[0] for v in destinations]),
                ("destination_valid", [v[1] for v in destinations]),
                ("port", f["Dst Port"].to_numpy()),
            ]:
                metadata[field][ix] = values
            names = np.where(yy == 0, "BENIGN", f.Label.str.strip().to_numpy())
            for name in np.unique(names):
                if str(name) not in families:
                    families[str(name)] = len(families)
                family_array[ix[names == name]] = families[str(name)]
            matched += len(ix)
        raw_offset += len(frame)
    metadata.flush()
    family_array.flush()
    assert raw_offset == len(y) and matched == n
    result = dict(
        completed_at=datetime.datetime.now().astimezone().isoformat(),
        capture="Thursday-01-03-2018.csv",
        capture_rows=len(y),
        evaluation_rows=n,
        train_end=train_end,
        evaluation_start=eval_start,
        training_rows=len(train),
        calibration_benign=len(calibration),
        threshold=threshold,
        threshold_evidence=cut,
        features=FIELDS,
        duration_unit="microseconds",
        preprocessing="No learned scaling or feature transformation; six original int64 exporter fields in recorded order.",
        model_file="cse_march1.joblib",
        model_sha256=sha(model_path),
        source_sha256=source_hash,
        source_archive_provenance=audit["provenance"],
        source_cache_sha256=sha(cache / "stream.npz"),
        reconstruction="One deterministic reconstruction because the historical runner did not persist a model. No original model-file identity claim.",
        historical_metrics=expected,
        original_runtime_max_score_error=max_error,
        all_evaluation_chunks_match=True,
        families={str(v): k for k, v in families.items()},
        metadata_separation="Family labels stored separately in evaluation_family.npy; inference metadata contains no labels.",
        evaluation_missing_metadata=int(
            (~metadata["source_valid"] | ~metadata["destination_valid"]).sum()
        ),
        files={p.name: sha(p) for p in out.glob("*.npy")},
        source_code_sha256={
            p.name: sha(p)
            for p in [r / "run_corrected_replay_frozen.py", threshold_source]
        },
        wall_s=time.perf_counter() - start,
        scope="Same corrected capture, chronological train/calibration/evaluation thirds. Historical development only; pooled compliance is not a live guarantee; worst chunk FPR is 2.32%.",
    )
    (out / "manifest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (ROOT / "docs/platform/cse_profile_reconstruction.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                k: result[k]
                for k in [
                    "capture_rows",
                    "evaluation_rows",
                    "threshold",
                    "model_sha256",
                    "original_runtime_max_score_error",
                    "wall_s",
                ]
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    with threadpool_limits(limits=1):
        main()
