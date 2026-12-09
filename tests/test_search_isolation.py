"""Actual child-process engineering checks; fixture accuracy is not research evidence."""

import os, threading, time, uuid
import psutil
from fastapi.testclient import TestClient
from test_search_jobs import cache, TOKEN, HEADERS
from autoshield.platform.api import create_app
from autoshield.platform.store import SearchJob, SearchWorker, connect
from autoshield.platform.search_supervisor import run_isolated, cleanup_workers


def test_real_search_in_separate_process(cache, tmp_path):
    app = create_app(
        "sqlite:///" + str(tmp_path / "isolated.db"),
        TOKEN,
        search_directory=cache,
        artifact_directory=tmp_path / "artifacts",
    )
    with TestClient(app) as c:
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={
                "algorithm": "random",
                "candidate_budget": 2,
                "fit_rows": 500,
                "validation_rows": 500,
                "runtime_budget_s": 120,
            },
        )
        assert r.status_code == 202, r.text
        result = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()
        job = result["job"]
        assert job["state"] == "completed", job
        execution = job["result"]["execution"]
        assert execution["mode"] == "isolated_process"
        assert execution["worker_pid"] != os.getpid()
        assert execution["return_code"] == 0
        assert execution["sampled_peak_rss_bytes"] > 0
        assert len(result["candidates"]) == 2
        with app.state.sessions() as s:
            assert s.get(SearchWorker, job["id"]).state == "exited"


def test_cancel_owned_worker_and_restart_does_not_kill_unrelated_process(
    cache, tmp_path
):
    url = "sqlite:///" + str(tmp_path / "cancel.db")
    engine, S = connect(url)
    jid = str(uuid.uuid4())
    with S.begin() as s:
        s.add(
            SearchJob(
                id=jid,
                request={
                    "algorithm": "random",
                    "candidate_budget": 16,
                    "runtime_budget_s": 120,
                },
            )
        )
    thread = threading.Thread(
        target=run_isolated, args=(jid, S, url, cache, tmp_path / "artifacts")
    )
    thread.start()
    deadline = time.monotonic() + 15
    pid = None
    owned_children = []
    while time.monotonic() < deadline:
        with S.begin() as s:
            lease = s.get(SearchWorker, jid)
            if lease:
                pid = lease.pid
                owned_children = psutil.Process(pid).children(recursive=True)
                if os.name != "nt" or owned_children:
                    s.get(SearchJob, jid).state = "cancel_requested"
                    break
        time.sleep(0.05)
    thread.join(15)
    assert pid is not None and not thread.is_alive()
    assert not psutil.pid_exists(pid)
    assert all(not child.is_running() for child in owned_children)
    with S.begin() as s:
        assert s.get(SearchJob, jid).state == "cancelled"
        # Deliberately record this test process with the correct birth time but
        # wrong command. Restart cleanup must refuse to kill it.
        s.add(SearchJob(id="unrelated", request={}))
        s.add(
            SearchWorker(
                job_id="unrelated",
                pid=os.getpid(),
                create_time=psutil.Process().create_time(),
                host=__import__("socket").gethostname(),
                state="running",
            )
        )
    cleanup_workers(S)
    with S() as s:
        assert s.get(SearchWorker, "unrelated").state == "orphan_unverified"
    engine.dispose()
