"""Small matched-budget functional experiment on previously explored NF data."""

from pathlib import Path
import argparse, datetime, json, secrets, uuid
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    token = secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + token}
    app = create_app(
        "sqlite:///"
        + str(root / "platform_state" / ("matched-" + uuid.uuid4().hex + ".db")),
        token,
        search_directory=a.directory,
    )
    results = []
    with TestClient(app) as client:
        for seed in [42, 43]:
            pair = []
            for algorithm in ["mopso", "random"]:
                response = client.post(
                    "/api/searches",
                    headers=headers,
                    json={
                        "algorithm": algorithm,
                        "candidate_budget": 8,
                        "fit_rows": 5000,
                        "validation_rows": 2000,
                        "seed": seed,
                        "runtime_budget_s": 120,
                    },
                )
                assert response.status_code == 202, response.text
                detail = client.get(
                    "/api/searches/" + response.json()["id"], headers=headers
                ).json()
                assert detail["job"]["state"] == "completed", detail
                assert detail["job"]["result"]["unique_evaluations"] == 8
                pair.append(detail)
            assert [r["configuration"] for r in pair[0]["candidates"][:4]] == [
                r["configuration"] for r in pair[1]["candidates"][:4]
            ]
            results.extend(pair)
    output = {
        "completed_at": datetime.datetime.now().astimezone().isoformat(),
        "scope": "Functional integration, two seeds and eight unique fits each. Shared first four proposals, same fit/selection/calibration/diagnostic samples per seed. Different proposals after initial swarm. Not sufficient for optimizer superiority or independent validation.",
        "jobs": results,
    }
    target = root / "docs/platform/optimizer_integration_results.json"
    target.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(
        json.dumps(
            [
                {
                    "algorithm": j["job"]["result"]["algorithm"],
                    "seed": j["job"]["request"]["seed"],
                    "unique": j["job"]["result"]["unique_evaluations"],
                    "proposals": j["job"]["result"]["proposal_calls"],
                    "wall_s": j["job"]["result"]["wall_s"],
                    "diagnostic": j["job"]["result"]["diagnostic"],
                }
                for j in results
            ],
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
