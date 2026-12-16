"""Frozen native model reload, final descriptive metrics, and offline ASGI parity."""

from pathlib import Path
import os, json, time, uuid
import numpy as np, joblib, psutil
from scipy.stats import beta
from sklearn.metrics import roc_auc_score
from fastapi.testclient import TestClient
from autoshield.platform.native_model import NativeDataset
from autoshield.platform.api import create_app
from autoshield.network.packets import read_pcap
from autoshield.network.flows import FlowEngine
from autoshield.network.native import transform


def main():
    root = Path(__file__).resolve().parents[1]
    directory = root / "platform_state/native_experiment_v1"
    report = json.loads((directory / "results.json").read_text())
    ds = NativeDataset(root / "platform_state/native_dataset_v2")
    x, y, family, rows = ds.load("evaluation")
    result = []
    rss = []
    for r in report["results"]:
        model = joblib.load(directory / r["artifact"])
        score = model.predict_proba(x)[:, 1]
        m = r["evaluation"]
        r["evaluation"]["partial_auc"] = float(roc_auc_score(y, score, max_fpr=0.001))
        r["evaluation"]["fn"] = m["attacks"] - m["tp"]
        r["evaluation"]["tn"] = m["benign"] - m["fp"]
        r["uncertainty"] = {
            "iid_binomial_fpr_95pct_interval": [
                (
                    float(beta.ppf(0.025, m["fp"], m["benign"] - m["fp"] + 1))
                    if m["fp"]
                    else 0
                ),
                (
                    float(beta.ppf(0.975, m["fp"] + 1, m["benign"] - m["fp"]))
                    if m["fp"] < m["benign"]
                    else 1
                ),
            ],
            "limits": "Unadjusted IID illustration only; dependent observations, one final session, multiple models. Not population assurance.",
        }
        rss.append(psutil.Process().memory_info().rss)
    # Derive actual flow dictionaries for 32 admitted records; no labels sent.
    wanted = {r["local_segment_id"]: r for r in rows[:32]}
    engine = FlowEngine()
    flows = {}
    pcap = next(
        Path("D:/AutoML-MOO/data/ctu_sme11/echo_pcaps/2023-02-26").glob("*.pcap")
    )
    for p in read_pcap(pcap, "ctu-session-audit"):
        for flow in engine.observe(p):
            if flow["flow_id"] in wanted:
                flows[flow["flow_id"]] = flow
        if len(flows) == len(wanted):
            break
    for flow in engine.finish():
        if flow["flow_id"] in wanted:
            flows[flow["flow_id"]] = flow
    assert len(flows) == 32
    batch = [flows[r["local_segment_id"]] for r in rows[:32]]
    assert np.array_equal(np.asarray([transform(f) for f in batch]), x[:32])
    os.environ["AUTOSHIELD_NATIVE_EXPERIMENT"] = str(directory)
    token = "native-runtime-local-test-only-token"
    app = create_app(
        "sqlite:///" + str(root / "platform_state/native-runtime-qa.db"), token
    )
    with TestClient(app) as client:
        versions = client.get(
            "/api/registry", headers={"Authorization": "Bearer " + token}
        ).json()["versions"]
        for r in report["results"]:
            version = next(
                v for v in versions if v["model_id"] == "native_" + r["name"]
            )
            response = client.post(
                "/api/native/offline-inference",
                headers={"Authorization": "Bearer " + token},
                json={"version_id": version["id"], "flows": batch},
            )
            assert response.status_code == 200, response.text
            model = joblib.load(directory / r["artifact"])
            body = response.json()
            assert np.array_equal(
                np.asarray(body["scores"]), model.predict_proba(x[:32])[:, 1]
            )
            assert body["qualified_production_alerts"] == 0
            result.append(
                {
                    "name": r["name"],
                    "actual_raw_flow_records": 32,
                    "api_scores_match": True,
                    "production_alerts": 0,
                    "registry_assessments": version["assessments"],
                }
            )
            rss.append(psutil.Process().memory_info().rss)
    (root / "docs/platform/native_first_experiment.json").write_text(
        json.dumps(report, indent=2)
    )
    (root / "docs/platform/native_runtime_validation.json").write_text(
        json.dumps(
            {
                "models": result,
                "sampled_max_combined_validation_process_rss_bytes": max(rss),
                "memory_scope": "Observed validation process RSS including imports, all model loads and API; not fitting peak, isolated service memory or Pi",
                "inference_attempts": 32 * len(result),
                "native_live_inference_enabled": False,
            },
            indent=2,
        )
    )
    print(
        "Validated",
        len(result),
        "registered native artifacts and",
        32 * len(result),
        "offline ASGI predictions",
    )


if __name__ == "__main__":
    main()
