"""Run one bounded two-fit reference job on approved NF development caches."""

from pathlib import Path
import argparse, json, secrets, time, datetime
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache-directory", type=Path, required=True)
    a = p.parse_args()
    token = secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + token}
    state = ROOT / "platform_state"
    state.mkdir(exist_ok=True)
    started = time.perf_counter()
    with TestClient(
        create_app(
            "sqlite:///" + str(state / ("reference-" + secrets.token_hex(4) + ".db")),
            token,
            search_directory=a.cache_directory,
        )
    ) as c:
        response = c.post(
            "/api/searches",
            headers=headers,
            json={
                "candidate_budget": 2,
                "fit_rows": 5000,
                "validation_rows": 2000,
                "seed": 42,
            },
        )
        assert response.status_code == 202, response.text
        detail = c.get("/api/searches/" + response.json()["id"], headers=headers).json()
        assert detail["job"]["state"] == "completed", detail
        assert detail["job"]["result"]["deployment_state"] == "NO QUALIFIED CANDIDATE"
        assert (
            c.post(
                "/api/searches/" + response.json()["id"] + "/cancel", headers=headers
            ).status_code
            == 409
        )
    out = dict(
        checked_at=datetime.datetime.now().astimezone().isoformat(),
        wall_s=time.perf_counter() - started,
        source="Previously explored NF-ToN-IoT-v3 chronological development caches; protected UNSW excluded",
        methodology="Two fixed configurations; no search tuning based on later diagnostics; maximum benign calibration threshold. No optimizer-superiority, independent-validation or novelty claim.",
        **detail,
    )
    (ROOT / "docs/platform/reference_search_smoke_results.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
