"""Real replay integration measurement; no accuracy evaluation or protected data."""

import argparse, json, secrets, time, platform, hashlib
from pathlib import Path
import psutil
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--rows", type=int, default=10000)
    args = p.parse_args()
    if not 1 <= args.rows <= 10000:
        p.error("rows must be 1..10000")
    state = ROOT / "platform_state"
    state.mkdir(exist_ok=True)
    token = secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + token}
    records = []
    database = "sqlite:///" + str(state / ("smoke-" + secrets.token_hex(4) + ".db"))
    process = psutil.Process()
    cpu0 = sum(process.cpu_times()[:2])
    wall = time.perf_counter()
    with TestClient(create_app(database, token, args.input)) as c:
        for model in ["flow", "hybrid"]:
            start = time.perf_counter()
            r = c.post(
                "/api/replays",
                headers=headers,
                json={"model": model, "max_rows": args.rows},
            )
            assert r.status_code == 202, r.text
            status = c.get("/api/overview", headers=headers).json()
            run = next(x for x in status["runs"] if x["id"] == r.json()["id"])
            assert run["state"] == "completed" and run["processed"] == args.rows, run
            records.append(
                dict(
                    model=model,
                    rows=run["processed"],
                    unverified_alarms=run["alerts"],
                    request_to_completed_ms=(time.perf_counter() - start) * 1000,
                    timings=run["timings"],
                )
            )
        with c.websocket_connect("/api/events") as ws:
            ws.send_json({"token": token})
            message = ws.receive_json()
            assert message["data"]["flows"] == args.rows * 2
        assert c.post("/api/models/flow/promote", headers=headers).status_code == 409
        assert status["live_fpr"] is None and status["live_recall"] is None
    out = dict(
        checked_at=__import__("datetime").datetime.now().astimezone().isoformat(),
        hardware=platform.platform(),
        processor=platform.processor(),
        mode="historical_replay",
        source="NF-ToN-IoT-v3 previously explored chronological prefix; labels ignored",
        records=records,
        wall_s=time.perf_counter() - wall,
        process_cpu_s=sum(process.cpu_times()[:2]) - cpu0,
        rss_bytes=process.memory_info().rss,
        scope="API/TestClient plus actual features/native inference/SQL persistence; excludes browser rendering, collector/exporter IO and traffic waiting. Not an accuracy, throughput-capacity, independent-validation or Raspberry Pi result.",
        websocket_verified=True,
        unqualified_promotion_blocked=True,
        live_quality_metrics_unavailable=True,
        model_manifest_sha256=hashlib.sha256(
            (ROOT / "models/manifest.json").read_bytes()
        ).hexdigest(),
    )
    (ROOT / "docs/platform/replay_smoke_results.json").write_text(
        json.dumps(out, indent=2)
    )
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
