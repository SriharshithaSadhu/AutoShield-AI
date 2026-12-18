"""In-batch/retry identity, auth/mode and atomicity regressions."""

import copy, uuid
import pytest
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.network.packets import decode_packet
from autoshield.network.normalize import wrap_packet
from packet_reference import ethernet_ipv4
from test_network_intelligence import enroll, send, TOKEN, AUTH


@pytest.mark.parametrize("enabled", ["0", "1"])
def test_bounded_duplicate_lookup_preserves_atomic_source_contract(
    tmp_path, monkeypatch, enabled
):
    monkeypatch.setenv("AUTOSHIELD_BATCH_DEDUP", enabled)
    app = create_app("sqlite:///" + str(tmp_path / "events.db"), TOKEN)
    with TestClient(app) as c:
        source = enroll(c)
        raw = ethernet_ipv4()
        packet = decode_packet(raw, 10**9, len(raw), 1, str(uuid.uuid4()))
        event = wrap_packet(
            packet, "fixture0", "dedup-fixture", "reference_fixture", "native_pcap_v1"
        )
        r = send(c, source, [event, event])
        assert r.status_code == 200, r.text
        assert r.json()["accepted"] == 1 and r.json()["duplicates"] == 1
        assert send(c, source, [event]).json()["duplicates"] == 1
        new = copy.deepcopy(event)
        new["observation_id"] = str(uuid.uuid4())
        new["data"]["event_id"] = new["observation_id"]
        invalid = copy.deepcopy(new)
        invalid["observation_id"] = str(uuid.uuid4())
        invalid["data"]["event_id"] = invalid["observation_id"]
        invalid["interface"] = "wrong-source"
        assert send(c, source, [new, invalid]).status_code == 422
        # The earlier event in the rejected transaction must not survive.
        assert send(c, source, [new]).json()["accepted"] == 1
        duplicate_wrong = copy.deepcopy(event)
        duplicate_wrong["interface"] = "wrong-source"
        assert send(c, source, [duplicate_wrong]).status_code == 422
