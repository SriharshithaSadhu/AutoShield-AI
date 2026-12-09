"""Owned process isolation with sampled budgets and identity-checked restart cleanup.

Single API process per database. This is not an OS memory allocation sandbox.
"""

import os, socket, subprocess, sys, time
from pathlib import Path
import psutil
from sqlalchemy import select
from .store import SearchJob, SearchWorker, Audit

MODULE = "autoshield.platform.search_worker"


def stop_owned(process):
    descendants = []
    try:
        descendants = psutil.Process(process.pid).children(recursive=True)
    except psutil.NoSuchProcess:
        pass
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    # Windows venv launchers can spawn a second Python process. The launcher
    # exiting does not prove training stopped; terminate known descendants too.
    for item in reversed(descendants):
        try:
            item.terminate()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(descendants, timeout=2)
    for item in alive:
        try:
            item.kill()
        except psutil.NoSuchProcess:
            pass
    psutil.wait_procs(alive, timeout=3)


def cleanup_workers(S):
    """Only kill a recorded worker on this host with matching PID birth and command."""
    with S.begin() as s:
        for lease in s.scalars(
            select(SearchWorker).where(SearchWorker.state == "running")
        ):
            status = "orphan_unverified"
            if lease.host == socket.gethostname():
                try:
                    p = psutil.Process(lease.pid)
                    args = p.cmdline()
                    if (
                        abs(p.create_time() - lease.create_time) < 0.01
                        and MODULE in args
                        and lease.job_id in args
                    ):
                        descendants = p.children(recursive=True)
                        p.terminate()
                        try:
                            p.wait(timeout=2)
                        except psutil.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=3)
                        for item in descendants:
                            try:
                                item.terminate()
                            except psutil.NoSuchProcess:
                                pass
                        _, alive = psutil.wait_procs(descendants, timeout=2)
                        for item in alive:
                            try:
                                item.kill()
                            except psutil.NoSuchProcess:
                                pass
                        status = "restart_terminated"
                except psutil.NoSuchProcess:
                    # A dead launcher alone cannot prove that an unrecorded
                    # interpreter descendant also exited. Do not claim cleanup.
                    status = "parent_exited_unverified"
                except (psutil.AccessDenied, psutil.TimeoutExpired):
                    pass
            lease.state = status
            s.add(
                Audit(
                    kind="search_worker_cleanup",
                    detail={"job_id": lease.job_id, "state": status},
                )
            )


def run_isolated(jid, S, database_url, data, artifacts):
    if database_url in ("sqlite://", "sqlite:///:memory:"):
        raise ValueError("Process isolation requires a persistent database")
    log_dir = Path(artifacts).parent / "worker_logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    # Operator/sensor tokens are not needed by a training worker.
    for key in ["AUTOSHIELD_API_TOKEN", "AUTOSHIELD_SENSOR_TOKEN"]:
        env.pop(key, None)
    env.update(
        AUTOSHIELD_WORKER_DATABASE=database_url,
        AUTOSHIELD_WORKER_DATA=str(data),
        AUTOSHIELD_WORKER_ARTIFACTS=str(artifacts),
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
    )
    started = time.perf_counter()
    peak = 0
    cpu = None
    reason = None
    priority = "unchanged"
    with S() as s:
        request = s.get(SearchJob, jid).request
    limit = request.get("runtime_budget_s", 120)
    memory = request.get("memory_budget_mib", 768) * 2**20
    with (log_dir / (jid + ".log")).open("wb") as log:
        child = subprocess.Popen(
            [sys.executable, "-m", MODULE, jid],
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            proc = psutil.Process(child.pid)
            with S.begin() as s:
                s.add(
                    SearchWorker(
                        job_id=jid,
                        pid=child.pid,
                        create_time=proc.create_time(),
                        host=socket.gethostname(),
                        state="running",
                    )
                )
            try:
                proc.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 5)
                priority = "below_normal" if os.name == "nt" else "nice_5"
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
            while child.poll() is None:
                with S() as s:
                    state = s.get(SearchJob, jid).state
                if state in ("cancel_requested", "interrupted"):
                    reason = state
                    break
                if time.perf_counter() - started > limit:
                    reason = "runtime_budget"
                    break
                try:
                    members = [proc] + proc.children(recursive=True)
                    rss = 0
                    sampled_cpu = 0
                    for member in members:
                        try:
                            rss += member.memory_info().rss
                            times = member.cpu_times()
                            sampled_cpu += times.user + times.system
                            # Apply priority to actual workers, including a
                            # Windows venv launcher's interpreter child.
                            member.nice(
                                psutil.BELOW_NORMAL_PRIORITY_CLASS
                                if os.name == "nt"
                                else 5
                            )
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    peak = max(peak, rss)
                    cpu = max(cpu or 0, sampled_cpu)
                    if rss > memory:
                        reason = "memory_budget"
                        break
                except psutil.NoSuchProcess:
                    break
                time.sleep(0.1)
        finally:
            stop_owned(child)
            with S.begin() as s:
                lease = s.get(SearchWorker, jid)
                if lease:
                    lease.state = "exited"
                job = s.get(SearchJob, jid)
                if reason:
                    job.state = (
                        "cancelled"
                        if reason == "cancel_requested"
                        else "interrupted" if reason == "interrupted" else "limited"
                    )
                elif job.state in ("queued", "running", "cancel_requested"):
                    job.state = "failed"
                    job.error = "Training worker exited before completing the job; inspect private worker log."
                execution = {
                    "mode": "isolated_process",
                    "worker_pid": child.pid,
                    "api_pid": os.getpid(),
                    "return_code": child.returncode,
                    "wall_s": time.perf_counter() - started,
                    "sampled_peak_rss_bytes": peak,
                    "sampled_cpu_s": cpu,
                    "priority": priority,
                    "stop_reason": reason,
                    "budget_scope": "100ms sampled aggregate owned process-tree RSS and wall watchdog; not an OS hard memory cap",
                }
                job.result = {**(job.result or {}), "execution": execution}
                s.add(
                    Audit(
                        kind="search_worker_exited", detail={"job_id": jid, **execution}
                    )
                )
