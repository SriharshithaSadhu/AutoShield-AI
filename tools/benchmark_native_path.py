"""Raw completed-flow -> Native16 -> audited offline API timing (desktop only)."""

from pathlib import Path
import json, time, secrets, numpy as np
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.platform.native_model import NativeDataset
from autoshield.network.packets import read_pcap
from autoshield.network.flows import FlowEngine

ROOT = Path(__file__).resolve().parents[1]


def main():
    ds = NativeDataset(ROOT / "platform_state/native_dataset_v2")
    # Previously scored source reused only as completed-flow runtime input.
    rows = ds.load("evaluation")[3][:32]
    wanted = {r["local_segment_id"] for r in rows}
    engine = FlowEngine()
    flows = {}
    pcap = next(
        Path("D:/AutoML-MOO/data/ctu_sme11/echo_pcaps/2023-02-26").glob("*.pcap")
    )
    for packet in read_pcap(pcap, "ctu-session-audit"):
        for flow in engine.observe(packet):
            if flow["flow_id"] in wanted:
                flows[flow["flow_id"]] = flow
        if len(flows) == 32:
            break
    for flow in engine.finish():
        if flow["flow_id"] in wanted:
            flows[flow["flow_id"]] = flow
    batch = [flows[r["local_segment_id"]] for r in rows]
    assert len(batch) == 32
    private = ROOT / "platform_state" / ("native-timing-" + secrets.token_hex(4))
    private.mkdir()
    token = secrets.token_urlsafe(24)
    app = create_app("sqlite:///" + str(private / "state.db"), token)
    samples = []
    with TestClient(app) as c:
        h = {"Authorization": "Bearer " + token}
        version = next(
            v
            for v in c.get("/api/registry", headers=h).json()["versions"]
            if v["model_id"] == "native_fixed_tree_43"
        )
        for size, repeats in ((1, 11), (32, 11)):
            for i in range(repeats):
                t = time.perf_counter_ns()
                response = c.post(
                    "/api/native/offline-inference",
                    headers=h,
                    json={"version_id": version["id"], "flows": batch[:size]},
                )
                wall = time.perf_counter_ns() - t
                assert response.status_code == 200, response.text
                r = response.json()
                assert r["qualified_production_alerts"] == 0
                samples.append(
                    {
                        "batch_rows": size,
                        "index": i,
                        "client_json_http_asgi_response_ns": wall,
                        "handler_stages_ns": r["timings_ns"],
                        "artifact_sha256": r["artifact_sha256"],
                    }
                )
    report = {
        "samples": samples,
        "warm_p95_client_ms": {
            str(size): float(
                np.percentile(
                    [
                        s["client_json_http_asgi_response_ns"] / 1e6
                        for s in samples
                        if s["batch_rows"] == size and s["index"] > 0
                    ],
                    95,
                )
            )
            for size in (1, 32)
        },
        "scope": "Actual raw completed-flow API input and audit commit. First request vs subsequent process/filesystem warm requests; model reload each request. Initialized-app first request is not OS/process cold boot. TestClient ASGI transport is not real network TLS or live alert delivery. Packet-to-flow construction and Pi unmeasured here. No labels supplied to inference.",
    }
    (ROOT / "docs/platform/native_end_to_end_timing_v1.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(report["warm_p95_client_ms"])


if __name__ == "__main__":
    main()
