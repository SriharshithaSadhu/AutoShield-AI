"""Run only a verified, frozen native protocol in a fresh output directory."""

import argparse, json
from pathlib import Path
from autoshield.platform.native_model import experiment


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    result = experiment(a.dataset, a.output)
    print(
        json.dumps(
            {
                "results": str(a.output / "results.json"),
                "models": len(result["results"]),
                "state": "NO QUALIFIED CANDIDATE unless independently qualified; no deployment performed",
            }
        )
    )
