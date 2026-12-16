"""Predeclared four-day CTU extraction only; no model fitting or scoring."""

from pathlib import Path
import hashlib, json, subprocess, sys, time, os

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.getenv("AUTOSHIELD_CTU_SOURCE", "D:/AutoML-MOO/data/ctu_sme11"))
DAYS = {
    "fit": "2023-02-20",
    "selection": "2023-02-21",
    "calibration": "2023-02-22",
    "evaluation": "2023-02-26",
}


def main():
    private = ROOT / "platform_state/native_sessions_v1"
    private.mkdir(exist_ok=True)
    public = ROOT / "docs/platform/native_sessions"
    public.mkdir(exist_ok=True)
    policy = {
        "chosen_before_model_scores": True,
        "sessions": DAYS,
        "rationale": "Earliest three local capture days for fit/selection/calibration, latest previously mapping-audited day for never-model-scored evaluation. Same source/device, not independent network. Excludes larger intervening captures to bound cost.",
        "mapping_contract_sha256": json.loads(
            (ROOT / "docs/platform/ctu_mapping_contract_v1.json").read_text()
        )["sha256"],
        "source_mib_limit_per_session": 180,
        "total_wall_budget_s": 900,
        "downloads": 0,
        "representation_primary": "autoshield_native16_v1",
        "window_scope": "Eligibility audit only in first model pilot",
    }
    (public / "selection_policy.json").write_text(json.dumps(policy, indent=2))
    started = time.monotonic()
    for partition, day in DAYS.items():
        output = public / (day + ".json")
        if output.exists() and (private / day / "native16_labeled.jsonl").exists():
            continue
        measured = private / (day + "_audit.json")
        pcap = next((SOURCE / "echo_pcaps" / day).glob("*.pcap"))
        with (private / (day + ".log")).open("wb") as log:
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools/audit_ctu_native_session.py"),
                    "--pcap",
                    str(pcap),
                    "--conn",
                    str(SOURCE / "extracted" / day / "zeek/conn.log.labeled"),
                    "--labels",
                    str(SOURCE / "extracted" / day / "artifacts/labels.config"),
                    "--private",
                    str(private / day),
                    "--output",
                    str(measured),
                    "--session",
                    "Echo / " + day,
                    "--max-source-mib",
                    "180",
                ],
                stdout=log,
                stderr=log,
                check=True,
                timeout=max(1, 900 - (time.monotonic() - started)),
            )
        d = json.loads(measured.read_text())
        if output.exists():
            published = json.loads(output.read_text())
            if (
                published["files"] != d["files"]
                or published["native16"] != d["native16"]
            ):
                raise ValueError(
                    "Re-extraction differs from published source/membership audit; original evidence preserved"
                )
        else:
            output.write_text(json.dumps(d, indent=2))
        print(partition, day, d["native16"], flush=True)


if __name__ == "__main__":
    main()
