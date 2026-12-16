"""Same causal fixture trace, bounded transaction cache on/off equivalence."""

import uuid
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from autoshield.platform.api import create_app
from autoshield.platform.store import ObservedAsset, Relationship
from autoshield.network.normalize import wrap_packet
from autoshield.network.packets import decode_packet
from packet_reference import ethernet_ipv4
from test_network_intelligence import enroll, send, AUTH, TOKEN


def test_batch_cache_reduces_queries_without_changing_evidence(tmp_path, monkeypatch):
    outcomes = []
    for enabled in (False, True):
        monkeypatch.setenv("AUTOSHIELD_BATCH_ENTITY_CACHE", "1" if enabled else "0")
        app = create_app(
            "sqlite:///" + str(tmp_path / ("cache" + str(enabled) + ".db")), TOKEN
        )
        with TestClient(app) as c:
            source = enroll(c)
            events = []
            for i in range(40):
                raw = ethernet_ipv4(dst="192.0.2." + str(2 + i % 20), flags=2)
                p = decode_packet(
                    raw,
                    10**9 + i * 10**6,
                    len(raw),
                    1,
                    str(uuid.uuid5(uuid.NAMESPACE_URL, "cache-fixture" + str(i))),
                )
                events.append(
                    wrap_packet(
                        p,
                        "fixture0",
                        "cache-fixture",
                        "reference_fixture",
                        "native_pcap_v1",
                    )
                )
            queries = []
            engine = app.state.sessions.kw["bind"]

            def record(conn, cursor, statement, parameters, context, many):
                if statement.startswith("SELECT"):
                    queries.append(statement)

            event.listen(engine, "before_cursor_execute", record)
            assert send(c, source, events).json()["accepted"] == 40
            event.remove(engine, "before_cursor_execute", record)
            assert send(c, source, events).json()["duplicates"] == 40
            with app.state.sessions() as s:
                assets = sorted(
                    (a.address, a.count, a.evidence["observation_types"])
                    for a in s.scalars(select(ObservedAsset))
                )
                relations = sorted(
                    (r.source, r.destination, r.count)
                    for r in s.scalars(select(Relationship))
                )
            findings = c.get(
                "/api/network/detections?mode=reference_fixture", headers=AUTH
            ).json()
            canonical = [
                (
                    f["category"],
                    f["first_ns"],
                    f["last_ns"],
                    f["evidence"]["supporting_observations"],
                    f["evidence"].get("repeated_supporting_events"),
                )
                for f in findings
            ]
            outcomes.append((len(queries), assets, relations, canonical))
    assert outcomes[0][1:] == outcomes[1][1:]
    assert outcomes[1][0] < outcomes[0][0]
