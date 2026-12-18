"""Replay identical saved benign packet metadata through real authenticated ASGI.

No capture, fabricated telemetry or detection-accuracy claim. SQL hooks measure
actual statement execution; request time includes TestClient/validation costs.
"""

from pathlib import Path
import argparse, json, time, hashlib, secrets, os
from collections import Counter
from sqlalchemy import event
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.network.packets import read_pcap
from autoshield.network.normalize import wrap_packet


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    private = Path("platform_state") / ("ingestion-profile-" + secrets.token_hex(6))
    private.mkdir()
    token = secrets.token_urlsafe(32)
    app = create_app("sqlite:///" + str(private / "state.db"), token)
    counts = Counter()
    sql_ms = Counter()
    starts = []
    commit_ms = []
    engine = app.state.sessions.kw["bind"]

    def before(conn, cursor, statement, parameters, context, many):
        starts.append(time.perf_counter())

    def after(conn, cursor, statement, parameters, context, many):
        kind = statement.split()[0]
        counts[kind] += 1
        sql_ms[kind] += (time.perf_counter() - starts.pop()) * 1000

    def before_commit(session):
        if session.get_bind() is engine:
            session.info["profile_commit_started"] = time.perf_counter_ns()

    def after_commit(session):
        started = session.info.pop("profile_commit_started", None)
        if started is not None:
            commit_ms.append((time.perf_counter_ns() - started) / 1e6)

    with TestClient(app) as c:
        source = c.post(
            "/api/network-sensors",
            headers={"Authorization": "Bearer " + token},
            json={
                "name": "Saved controlled packet metadata profile",
                "interface": "offline0",
                "provider": "native_pcap_v1",
                "mode": "offline_pcap",
                "authorized_source": True,
            },
        ).json()
        events = [
            wrap_packet(
                r, "offline0", "profile-source", "offline_pcap", "native_pcap_v1"
            )
            for r in read_pcap(a.pcap, "profile-source")
        ]
        event.listen(engine, "before_cursor_execute", before)
        event.listen(engine, "after_cursor_execute", after)
        event.listen(app.state.sessions.class_, "before_commit", before_commit)
        event.listen(app.state.sessions.class_, "after_commit", after_commit)
        measurements = []
        accepted = 0
        for offset in range(0, len(events), 32):
            batch = events[offset : offset + 32]
            health = dict(
                collecting=False,
                observed_events=offset + len(batch),
                queue_dropped=0,
                delivery_errors=0,
                queue_depth=0,
                collection_errors=0,
                rss_bytes=0,
                process_cpu_s=0,
            )
            start = time.perf_counter()
            r = c.post(
                "/api/sensors/" + source["id"] + "/network-events",
                headers={"X-Sensor-Token": source["sensor_token"]},
                json={"health": health, "events": batch},
            )
            elapsed = (time.perf_counter() - start) * 1000
            if r.status_code != 200:
                raise ValueError(r.text)
            d = r.json()
            accepted += d["accepted"]
            measurements.append(
                {
                    "events": len(batch),
                    "client_ms": elapsed,
                    "server_ms": d["server_processing_ms"],
                    "enrichment_ms": d["detection_and_asset_ms"],
                }
            )
        event.remove(engine, "before_cursor_execute", before)
        event.remove(engine, "after_cursor_execute", after)
        event.remove(app.state.sessions.class_, "before_commit", before_commit)
        event.remove(app.state.sessions.class_, "after_commit", after_commit)
        summary = c.get(
            "/api/network/summary?mode=offline_pcap",
            headers={"Authorization": "Bearer " + token},
        ).json()
        findings = c.get(
            "/api/network/detections?mode=offline_pcap",
            headers={"Authorization": "Bearer " + token},
        ).json()
    result = {
        "source_sha256": hashlib.sha256(a.pcap.read_bytes()).hexdigest(),
        "events": len(events),
        "accepted": accepted,
        "requests": measurements,
        "sql_statements": dict(counts),
        "sql_execution_ms": dict(sql_ms),
        "transaction_commit_and_remaining_flush_ms": commit_ms,
        "configuration": {"batch_size": 32, "entity_cache": os.getenv("AUTOSHIELD_BATCH_ENTITY_CACHE", "1") == "1", "batch_dedup": os.getenv("AUTOSHIELD_BATCH_DEDUP", "1") == "1"},
        "instrumentation_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "timing_limits": "Session before_commit to after_commit includes any remaining ORM flush plus actual transaction commit. It is not isolated filesystem fsync. SQL execution times overlap this scope where flushed at commit. Do not add overlapping timers. Pydantic/authentication/Python persistence outside measured SQL remain in request residual.",
        "summary": summary,
        "findings": [
            {
                "category": r["category"],
                "first_ns": r["first_ns"],
                "last_ns": r["last_ns"],
                "evidence": r["evidence"],
            }
            for r in findings
        ],
        "scope": "Actual authenticated ASGI/SQL offline packet metadata path only; request and per-event units separate. No live transport, model or security accuracy claim.",
    }
    a.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "accepted": accepted,
                "sql": dict(counts),
                "server_ms": sum(r["server_ms"] for r in measurements),
                "enrichment_ms": sum(r["enrichment_ms"] for r in measurements),
            }
        )
    )


if __name__ == "__main__":
    main()
