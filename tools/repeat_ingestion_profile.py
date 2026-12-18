"""Counterbalanced identical-PCAP ASGI replay, separate from live results."""

import os, sys, json, subprocess, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    import argparse

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise ValueError("Fresh output required")
    trials = []
    for i, enabled in enumerate((False, True, True, False)):
        output = a.output.with_name(a.output.stem + f"_{i+1}.json")
        if output.exists():
            raise ValueError("Trial output already exists")
        env = os.environ.copy()
        env.update(
            AUTOSHIELD_BATCH_ENTITY_CACHE="1",
            AUTOSHIELD_BATCH_DEDUP="1" if enabled else "0",
        )
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/profile_network_ingestion.py"),
                "--pcap",
                str(a.pcap),
                "--output",
                str(output),
            ],
            env=env,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
        )
        trial = dict(
            order=i + 1,
            batch_dedup=enabled,
            entity_cache=True,
            exit_code=r.returncode,
            report=output.name,
        )
        if r.returncode == 0:
            d = json.loads(output.read_text(encoding="utf-8"))
            trial.update(
                events=d["events"],
                accepted=d["accepted"],
                sql=d["sql_statements"],
                server_ms=sum(v["server_ms"] for v in d["requests"]),
            )
            # Decision timestamps/DB identities are runtime-specific; causal
            # finding windows and retained source counts must remain identical.
            trial["equivalence"] = {
                "accepted": d["accepted"],
                "counts": d["summary"]["retained_observation_counts"],
                "findings": [
                    (
                        v["category"],
                        v["first_ns"],
                        v["last_ns"],
                        v["evidence"].get("supporting_observations"),
                    )
                    for v in d["findings"]
                ],
            }
        else:
            trial["error_tail"] = r.stderr[-1500:]
        trials.append(trial)
        a.output.write_text(
            json.dumps(
                {
                    "source_sha256": hashlib.sha256(a.pcap.read_bytes()).hexdigest(),
                    "batch_size": 32,
                    "order": "off/on/on/off",
                    "trials": trials,
                    "complete": len(trials) == 4,
                    "scope": "Authenticated deterministic ASGI and SQL replay; private fresh DB each trial. Not live throughput or network latency.",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(trial, flush=True)


if __name__ == "__main__":
    main()
