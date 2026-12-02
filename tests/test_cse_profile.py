"""Schema/inference boundary tests; generated observations are engineering fixtures."""

import json
import numpy as np
import pytest
from autoshield.platform.catalog import load_runtime
from autoshield.platform.profiles import CseFlow, cse_records, file_hash, CSE_FIELDS


def test_native_cse_predictions_and_rejected_schema():
    runtime = load_runtime("cse_march1")
    records = [CseFlow(i, 1, 2, 80, (6, 1000 + i, 1, 1, 60, 60)) for i in range(5)]
    expected = runtime.model.predict_proba(
        np.array([r.raw for r in records], dtype=np.int64)
    )[:, 1]
    result = runtime.score_batch(records)
    np.testing.assert_array_equal(result["scores"], expected)
    np.testing.assert_array_equal(result["alerts"], expected > runtime.threshold)
    with pytest.raises(ValueError, match="ordering"):
        runtime.score_batch(records[:1])
    with pytest.raises(ValueError, match="schema"):
        runtime.score_batch([object()])
    with pytest.raises(ValueError, match="1000"):
        runtime.score_batch(records * 201)


def test_cse_reader_opens_no_ground_truth_arrays(tmp_path, monkeypatch):
    metadata = np.array(
        [(1, 2, True, True, 80)],
        dtype=[
            ("source", "u4"),
            ("destination", "u4"),
            ("source_valid", "?"),
            ("destination_valid", "?"),
            ("port", "u2"),
        ],
    )
    for name, value in [
        ("features", np.array([[6, 1, 1, 1, 60, 60]], dtype="i8")),
        ("completion_ns", np.array([1000000], dtype="i8")),
        ("evaluation_metadata", metadata),
    ]:
        np.save(tmp_path / (name + ".npy"), value)
    files = {p.name: file_hash(p) for p in tmp_path.glob("*.npy")}
    proof = {
        "features": CSE_FIELDS,
        "model_sha256": "a" * 64,
        "source_sha256": "55b29d7b05cbe04192d31bdfe23e6c900c40d2497e26b21916e85c3cd64fc9e8",
        "evaluation_start": 0,
        "evaluation_rows": 1,
        "files": files,
    }
    (tmp_path / "manifest.json").write_text(json.dumps(proof))
    opened = []
    original = np.load

    def checked(path, **kwargs):
        opened.append(path.name)
        return original(path, **kwargs)

    monkeypatch.setattr(np, "load", checked)
    rows = list(cse_records(tmp_path, "a" * 64))
    assert len(rows) == 1 and set(opened) == set(files)
    with (tmp_path / "features.npy").open("ab") as f:
        f.write(b"tamper")
    with pytest.raises(ValueError, match="integrity"):
        list(cse_records(tmp_path, "a" * 64))


def test_cse_incompatible_profile_rejected(tmp_path):
    (tmp_path / "manifest.json").write_text(
        json.dumps({"features": ["invented"], "model_sha256": "a" * 64})
    )
    with pytest.raises(ValueError, match="Incompatible"):
        list(cse_records(tmp_path, "a" * 64))
