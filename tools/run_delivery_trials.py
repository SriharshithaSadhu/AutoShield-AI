"""Counterbalanced local-only trials after the soak, never parallel captures."""

from pathlib import Path
import argparse, hashlib, json, subprocess, sys, time
import psutil

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--authorize-loopback", action="store_true", required=True)
    p.add_argument("--after-soak", type=Path, required=True)
    a = p.parse_args()
    deadline = time.monotonic() + 1000
    while not a.after_soak.exists():
        if time.monotonic() > deadline:
            raise TimeoutError("Soak report unavailable; no trial started")
        time.sleep(1)
    # The soak report is written before its finally cleanup. Allow owned cleanup.
    time.sleep(8)
    trials = []
    for number, policy in enumerate(
        ("fifo", "resolution_priority", "resolution_priority", "fifo"), 1
    ):
        output = ROOT / f"docs/platform/delivery_v4_{number}_{policy}.json"
        log = ROOT / f"platform_state/delivery_v4_{number}.log"
        before = {
            "cpu_percent": psutil.cpu_percent(interval=1),
            "available_memory_bytes": psutil.virtual_memory().available,
        }
        with log.open("w", encoding="utf-8") as f:
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools/live_packet_smoke.py"),
                    "--authorize-loopback",
                    "--fanout-control",
                    "--workload-seconds",
                    "12",
                    "--flow-state-cap",
                    "32",
                    "--delivery-policy",
                    policy,
                    "--output",
                    str(output),
                ],
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=150,
                cwd=ROOT,
            )
        entry = {
            "order": number,
            "policy": policy,
            "exit_code": result.returncode,
            "environment_before": before,
            "output": output.name,
        }
        if output.exists():
            d = json.loads(output.read_text(encoding="utf-8"))
            a = d["agent"]
            w = d["window_delivery"]
            entry.update(
                {
                    "configuration": d["configuration"],
                    "reference_packets": d["reference_packets"],
                    "parsed_packets": a["collector"]["parsed_packets"],
                    "collector_losses": a["collector"]["queue_dropped"],
                    "collector_high_water": a["collector"].get("queue_high_water"),
                    "raw_delivery_losses": a["packet_queue_dropped"],
                    "summary_delivery_losses": a["summary_queue_dropped"],
                    "window_delivery_losses": a["window_queue_dropped"],
                    "window_receipt_p95_ms": w["complete_window_end_to_receipt_p95_ms"],
                    "windows_received": w["retained_windows"],
                    "windows_exported": w["expected_exported_windows"],
                    "shutdown_queue_remaining": a["collector"]["queue_depth"],
                    "shutdown_outbound_remaining": a["remaining_events"],
                    "evidence_missing": sum(
                        len(i.get("missing_retained_observation_ids", []))
                        for i in d["incident_evidence"]
                    ),
                    "resources": a["resources"],
                    "source_report_sha256": hashlib.sha256(
                        output.read_bytes()
                    ).hexdigest(),
                }
            )
        trials.append(entry)
    summary = {
        "protocol": "FIFO / priority / priority / FIFO, sequential after owned soak cleanup; same 12-second benign schedule, cap32, Window12 v1, 320 outbound +32 pending, collector256",
        "trials": trials,
        "scope": "Two trials per policy, variable achieved rates and background load; descriptive engineering comparisons, no statistical superiority or detection-accuracy claim",
    }
    (ROOT / "docs/platform/delivery_v4_comparison.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
