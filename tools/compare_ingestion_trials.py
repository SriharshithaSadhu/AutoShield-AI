"""Counterbalanced authorized cache-off/on live trials; fixed bounded queues."""

from pathlib import Path
import json, os, subprocess, sys, hashlib
import psutil

ROOT = Path(__file__).resolve().parents[1]


def main():
    if "--authorize-loopback" not in sys.argv:
        raise PermissionError("Explicit loopback authorization required")
    dedup_comparison = "--readiness-dedup" in sys.argv
    prefix = (
        "ingestion_readiness_dedup_v1"
        if dedup_comparison
        else ("ingestion_retry" if "--retry" in sys.argv else "ingestion_trial")
    )
    trials = []
    for i, enabled in enumerate((False, True, True, False), 1):
        env = os.environ.copy()
        env["AUTOSHIELD_BATCH_ENTITY_CACHE"] = (
            "1" if dedup_comparison or enabled else "0"
        )
        if dedup_comparison:
            env["AUTOSHIELD_BATCH_DEDUP"] = "1" if enabled else "0"
        output = ROOT / f"docs/platform/{prefix}_{i}.json"
        if output.exists():
            raise ValueError("Fresh live comparison outputs required")
        before = psutil.cpu_percent(interval=1)
        with (ROOT / f"platform_state/{prefix}_{i}.log").open("wb") as log:
            r = subprocess.Popen(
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
                    "resolution_priority",
                    "--output",
                    str(output),
                ],
                env=env,
                cwd=ROOT,
                stdout=log,
                stderr=log,
            )
            timed_out = False
            try:
                r.wait(timeout=150)
            except subprocess.TimeoutExpired:
                from autoshield.platform.search_supervisor import stop_owned

                timed_out = True
                stop_owned(r)
        entry = {
            "order": i,
            "entity_cache": True if dedup_comparison else enabled,
            "batch_dedup": (
                enabled
                if dedup_comparison
                else os.getenv("AUTOSHIELD_BATCH_DEDUP", "1") == "1"
            ),
            "timed_out": timed_out,
            "execution_status": "startup_or_execution_failure",
            "exit_code": r.returncode,
            "background_cpu_percent_before": before,
            "report": output.name,
        }
        if output.exists():
            d = json.loads(output.read_text())
            a = d["agent"]
            entry.update(
                {
                    "execution_status": (
                        "completed_measured_trial"
                        if r.returncode == 0
                        else "incomplete_report"
                    ),
                    "readiness": d.get("readiness"),
                    "parsed": a["collector"]["parsed_packets"],
                    "reference": d["reference_packets"],
                    "collector_drops": a["collector"]["queue_dropped"],
                    "raw_drops": a["packet_queue_dropped"],
                    "summary_drops": a["summary_queue_dropped"],
                    "window_delivery": d["window_delivery"],
                    "server_p95_ms": a["server_processing_p95_ms"],
                    "http_p95_ms": a["http_roundtrip_p95_ms"],
                    "resources": a["resources"],
                    "shutdown_pending": a["remaining_events"],
                    "shutdown_collector_queue": a["collector"]["queue_depth"],
                    "finding_categories": [v["category"] for v in d["detections"]],
                    "missing_evidence": sum(
                        len(v["missing_retained_observation_ids"])
                        for v in d["incident_evidence"]
                    ),
                    "report_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                }
            )
        if not output.exists():
            log_path = ROOT / f"platform_state/{prefix}_{i}.log"
            entry["diagnostic_tail"] = log_path.read_text(
                encoding="utf-8", errors="replace"
            )[-1500:]
        trials.append(entry)
        print(entry, flush=True)
    (ROOT / f"docs/platform/{prefix}_comparison.json").write_text(
        json.dumps(
            {
                "order": "off / on / on / off",
                "queue_and_workload": "Same resolution-priority 320+32 slots, collector256, flowcap32, frozen Window12, fixed thresholds and owned benign traffic schedule",
                "trials": trials,
                "limits": "Two descriptive trials per condition, achieved traffic and background load vary; not statistical superiority, attack accuracy or zero kernel loss",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
