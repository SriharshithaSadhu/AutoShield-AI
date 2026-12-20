"""Local authenticated integration API. Experimental predictions are never deployments."""

import os, secrets, uuid, asyncio, threading
from datetime import datetime, timezone
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    BackgroundTasks,
    WebSocket,
    WebSocketDisconnect,
    Query,
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, func, update
from .store import (
    connect,
    Run,
    Observation,
    Feedback,
    Audit,
    SearchJob,
    SearchCandidate,
    asdict,
    Sensor,
)
from .catalog import ROOT, catalog
from .replay import replay
from .search import run_search
from .moo_search import run_moo_search
from .search_contract import SearchRequest, specification
from typing import Literal
from .lifecycle import Registry, LifecycleError, Conflict
from .evidence_sources import bundled, search_candidates
from .evidence import PROFILES
from autoshield.network.events import FlowData


class NativeOfflineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version_id: str = Field(min_length=1, max_length=100)
    mode: Literal["offline_pcap"] = "offline_pcap"
    flows: list[FlowData] = Field(min_length=1, max_length=32)


class ReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(pattern="^(flow|hybrid|cse_march1|active)$", default="flow")
    deployment_profile: Literal["desktop_historical_replay"] = (
        "desktop_historical_replay"
    )
    max_rows: int = Field(default=2000, ge=1, le=3000000)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    observation_id: int = Field(gt=0)
    label: int = Field(ge=0, le=1)
    reviewer: str = Field(min_length=1, max_length=100)
    evidence: str = Field(min_length=10, max_length=2000)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    approved: Literal[True]
    expected_revision: int = Field(ge=0)
    reason: str = Field(min_length=10, max_length=2000)


class PromotionRequest(ApprovalRequest):
    version_id: str = Field(min_length=1, max_length=100)


def create_app(
    database_url=None,
    token=None,
    replay_path=None,
    runtime_factory=None,
    search_directory=None,
    artifact_directory=None,
    cse_directory=None,
    max_replay_rows=10000,
    search_execution="process",
):
    if search_execution not in ("process", "inline_test"):
        raise ValueError("Invalid search execution mode")
    secret = token or os.getenv("AUTOSHIELD_API_TOKEN", "")
    if len(secret) < 16:
        raise RuntimeError(
            "Set AUTOSHIELD_API_TOKEN to a private value of at least 16 characters."
        )
    url = database_url or os.getenv(
        "AUTOSHIELD_DATABASE_URL", "sqlite:///platform_state/autoshield.db"
    )
    if url.startswith("sqlite:///platform_state/"):
        Path("platform_state").mkdir(exist_ok=True)
    engine, S = connect(url)
    lock = threading.Lock()
    configured = replay_path or os.getenv("AUTOSHIELD_REPLAY_CSV")
    path = Path(configured).resolve() if configured else None
    cse_source = cse_directory or os.getenv("AUTOSHIELD_CSE_REPLAY_DIRECTORY")
    cse_path = Path(cse_source).resolve() if cse_source else None
    if not isinstance(max_replay_rows, int) or not 1 <= max_replay_rows <= 3000000:
        raise ValueError("Invalid server replay budget")

    def cse_available():
        return bool(cse_path and (cse_path / "manifest.json").is_file())

    search_source = search_directory or os.getenv("AUTOSHIELD_SEARCH_DATA")
    search_path = Path(search_source).resolve() if search_source else None
    artifact_path = Path(
        artifact_directory
        or os.getenv(
            "AUTOSHIELD_ARTIFACT_DIRECTORY", str(ROOT / "platform_state/candidates")
        )
    ).resolve()

    registry = Registry(S, artifact_path.parent / "registry")

    def refresh_registry():
        from .native_registry import native_candidates, compliant_native_candidate
        from .native_search import native_job_candidates

        registered, errors = [], []
        for builder in [
            lambda: bundled(),
            lambda: search_candidates(S, artifact_path),
            native_candidates,
            compliant_native_candidate,
            lambda: native_job_candidates(S, artifact_path),
        ]:
            try:
                candidates = builder()
            except (ValueError, OSError, KeyError) as exc:
                errors.append(str(exc))
                continue
            for evidence, blob in candidates:
                try:
                    registered.append(registry.register(evidence, blob))
                except (ValueError, OSError) as exc:
                    errors.append(str(exc))
        if errors:
            with S.begin() as s:
                s.add(Audit(kind="registry_refresh_failed", detail={"errors": errors}))
        return {"registered": registered, "errors": errors}

    def search_available():
        return bool(
            search_path
            and all(
                (search_path / f).is_file()
                for f in [
                    "manifest.json",
                    "train.npz",
                    "tune.npz",
                    "calibration.npz",
                    "evaluation.npz",
                ]
            )
        )

    import psutil

    process = psutil.Process()

    @asynccontextmanager
    async def lifespan(app):
        from .search_supervisor import cleanup_workers

        cleanup_workers(S)
        # In-memory jobs are not durable across restart; preserve partial rows
        # and mark interrupted runs explicitly instead of claiming completion.
        with S.begin() as s:
            for run in s.scalars(
                select(Run).where(Run.state.in_(["queued", "running"]))
            ):
                run.state = "interrupted"
                s.add(Audit(kind="replay_interrupted", detail={"run_id": run.id}))
            for job in s.scalars(
                select(SearchJob).where(
                    SearchJob.state.in_(["queued", "running", "cancel_requested"])
                )
            ):
                job.state = "interrupted"
                s.add(Audit(kind="search_interrupted", detail={"job_id": job.id}))
        refresh_registry()
        yield
        engine.dispose()

    app = FastAPI(title="AutoShield AI", version="0.2.0", lifespan=lifespan)
    app.state.sessions = S
    app.state.artifacts = artifact_path
    app.state.registry = registry
    auth = HTTPBearer(auto_error=False)

    def authorized(value: HTTPAuthorizationCredentials | None = Depends(auth)):
        if not value or not secrets.compare_digest(
            value.credentials.encode(), secret.encode()
        ):
            raise HTTPException(401, "Authentication required")

    from .sensor_api import install_sensor_api

    install_sensor_api(app, S, authorized)
    from .network_api import install_network_api

    install_network_api(app, S, authorized)
    from .shadow import install_shadow
    install_shadow(app, S, authorized)

    def overview():
        with S() as s:
            flows = s.scalar(select(func.count()).select_from(Observation))
            alarms = s.scalar(
                select(func.count())
                .select_from(Observation)
                .where(Observation.alert.is_(True))
            )
            reviewed = s.scalar(select(func.count()).select_from(Feedback))
            sensor_rows = list(s.scalars(select(Sensor)))
            live_collectors = sum(
                bool(
                    x.enabled
                    and x.last_heartbeat
                    and 0
                    <= (
                        datetime.now(timezone.utc)
                        - datetime.fromisoformat(x.last_heartbeat)
                    ).total_seconds()
                    < 15
                    and x.health.get("collecting")
                )
                for x in sensor_rows
            )
            return dict(
                mode="historical_replay",
                flows=flows,
                alerts=alarms,
                reviewed=reviewed,
                deployment_state="NO QUALIFIED CANDIDATE",
                sensor_state="TELEMETRY ONLY" if live_collectors else "NOT CONNECTED",
                collecting_sensors=live_collectors,
                live_accuracy=None,
                live_recall=None,
                live_fpr=None,
                active_deployments=registry.active(),
                warning="Research-only replay. Model alarms are unverified. No qualified live detector.",
                resources={
                    "rss_bytes": process.memory_info().rss,
                    "process_cpu_seconds": sum(process.cpu_times()[:2]),
                    "scope": "Current backend process only; not total system usage or Pi measurements.",
                },
                runs=[
                    asdict(x)
                    for x in s.scalars(
                        select(Run).order_by(Run.created.desc()).limit(20)
                    )
                ],
            )

    @app.get("/health")
    def health():
        return {"status": "ok", "mode": "research_prototype"}

    @app.get("/api/overview", dependencies=[Depends(authorized)])
    def get_overview():
        return overview()

    @app.get("/api/models", dependencies=[Depends(authorized)])
    def models():
        return catalog()

    @app.post("/api/native/offline-inference", dependencies=[Depends(authorized)])
    def native_offline(body: NativeOfflineRequest):
        import time
        request_started = time.perf_counter_ns()
        import numpy as np
        from autoshield.network.native import transform, contract

        try:
            load_started = time.perf_counter_ns()
            snapshot = registry.experimental_snapshot(body.version_id)
            artifact_load_ns = time.perf_counter_ns() - load_started
            if (
                snapshot.evidence.feature_schema.representation
                != "autoshield_native16_v1"
            ):
                raise ValueError("Only registered Native16 artifacts accepted")
            transform_started = time.perf_counter_ns()
            x = np.asarray(
                [transform(f.model_dump(mode="json")) for f in body.flows],
                dtype=np.float64,
            )
            transform_ns = time.perf_counter_ns() - transform_started
            inference_started = time.perf_counter_ns()
            scores = snapshot.estimator.predict_proba(x)[:, 1]
            inference_ns = time.perf_counter_ns() - inference_started
            threshold = snapshot.evidence.calibration["threshold"]
            decision_started = time.perf_counter_ns()
            decisions = (scores > threshold).tolist()
            decision_ns = time.perf_counter_ns() - decision_started
            persistence_started = time.perf_counter_ns()
            with S.begin() as s:
                s.add(
                    Audit(
                        kind="native_offline_inference",
                        detail={
                            "mode": "offline_pcap",
                            "version_id": snapshot.version_id,
                            "artifact_sha256": snapshot.artifact_sha256,
                            "rows": len(x),
                            "threshold": threshold,
                            "feature_schema_sha256": contract()["schema_sha256"],
                            "score_summary": {"min": float(scores.min()), "max": float(scores.max()), "mean": float(scores.mean())},
                            "positive_predictions": sum(decisions),
                            "feedback_eligibility": "Unverified predictions; never automatic labels",
                            "qualified_alerts": 0,
                        },
                    )
                )
            persistence_ns = time.perf_counter_ns() - persistence_started
            return {
                "mode": "experimental_offline",
                "version_id": snapshot.version_id,
                "artifact_sha256": snapshot.artifact_sha256,
                "feature_schema_sha256": contract()["schema_sha256"],
                "scores": scores.tolist(),
                "threshold": threshold,
                "decisions": decisions,
                "timings_ns": {"artifact_lookup_and_load": artifact_load_ns,
                    "raw_flow_validation_and_native16_transform": transform_ns,
                    "estimator_preprocessing_and_inference": inference_ns,
                    "threshold_decision": decision_ns,
                    "evidence_transaction_including_commit": persistence_ns,
                    "handler_until_response_construction": time.perf_counter_ns() - request_started},
                "timing_scope": "Raw completed-flow transform, model load, preprocessing/inference, decision and audit commit. Excludes packet-to-flow aggregation, HTTP/Pydantic/auth before handler and response transport. Every request reloads the artifact; warm means repeated process/filesystem, not resident-model cache.",
                "inference_attempts": len(x),
                "qualified_production_alerts": 0,
                "scope": "Unqualified offline predictions only; no live deployment or attack-accuracy assertion",
            }
        except (ValueError, LifecycleError) as exc:
            raise HTTPException(409, str(exc))

    @app.get("/api/registry", dependencies=[Depends(authorized)])
    def versions():
        return dict(
            versions=registry.versions(),
            active=registry.active(),
            history=registry.history(),
            profiles={k: v.model_dump() for k, v in PROFILES.items()},
        )

    @app.post("/api/registry/refresh", dependencies=[Depends(authorized)])
    def refresh():
        return refresh_registry()

    def switch(profile, body, rollback=False):
        try:
            return registry.switch(
                profile,
                getattr(body, "version_id", None),
                body.expected_revision,
                body.approved,
                body.reason,
                rollback=rollback,
            )
        except LifecycleError as exc:
            with S.begin() as s:
                s.add(
                    Audit(
                        kind="deployment_rejected",
                        detail={"profile": profile, "reason": str(exc)},
                    )
                )
            raise HTTPException(409, str(exc))

    @app.post("/api/deployments/{profile}/promote", dependencies=[Depends(authorized)])
    def deploy(profile: str, body: PromotionRequest):
        return switch(profile, body)

    @app.post("/api/deployments/{profile}/rollback", dependencies=[Depends(authorized)])
    def rollback(profile: str, body: ApprovalRequest):
        return switch(profile, body, True)

    @app.post("/api/models/{model}/promote", dependencies=[Depends(authorized)])
    def promote(model: str):
        candidate = next((x for x in catalog() if x["id"] == model), None)
        if not candidate:
            raise HTTPException(404, "Unknown trusted model")
        with S.begin() as s:
            s.add(
                Audit(
                    kind="promotion_rejected",
                    detail={"model": model, "reasons": candidate["rejection_reasons"]},
                )
            )
        raise HTTPException(
            409,
            {
                "state": "NO QUALIFIED CANDIDATE",
                "reasons": candidate["rejection_reasons"],
            },
        )

    @app.get("/api/capabilities", dependencies=[Depends(authorized)])
    def capabilities():
        return {
            "historical_replay": bool(path and path.is_file()),
            "corrected_cse_replay": cse_available(),
            "model_registry": True,
            "controlled_promotion": "Explicit approval; affects new historical replay jobs only. No live sensor.",
            "live_sensor": True,
            "live_model_inference": False,
            "live_packet_capture": False,
            "live_telemetry_ingestion": True,
            "sensor_adapter": "connection_table_v1: socket metadata only; no compatible live model",
            "modes": ["live_telemetry_only", "historical_replay", "research"],
            "autonomous_adaptation": False,
            "automl_jobs": search_available(),
            "automl_algorithm": ["mopso", "random", "fixed_reference_bank"],
            "feedback": True,
            "persistent_events": True,
            "streaming_api": True,
            "attack_family_prediction": False,
            "model_health": "INSUFFICIENT_VERIFIED_EVIDENCE",
        }

    @app.post("/api/replays", status_code=202, dependencies=[Depends(authorized)])
    def start(body: ReplayRequest, tasks: BackgroundTasks):
        snapshot = None
        if body.model == "active":
            try:
                snapshot = registry.snapshot(body.deployment_profile)
            except LifecycleError as exc:
                raise HTTPException(409, str(exc))
        model_id = snapshot.model_id if snapshot else body.model
        if model_id not in {"flow", "hybrid", "cse_march1"}:
            raise HTTPException(409, "Active model has no supported replay adapter")
        is_cse = model_id == "cse_march1"
        source = cse_path if is_cse else path
        if body.max_rows > max_replay_rows:
            raise HTTPException(
                422, "Request exceeds the configured server replay budget."
            )
        if (is_cse and not cse_available()) or (
            not is_cse and (not source or not source.is_file())
        ):
            raise HTTPException(
                409,
                "Configure a licensed, approved chronological replay CSV on the server.",
            )
        if not lock.acquire(blocking=False):
            raise HTTPException(
                409, "A compute job is already running; single-worker prototype."
            )
        rid = str(uuid.uuid4())
        try:
            with S.begin() as s:
                s.add(Run(id=rid, model=model_id, max_rows=body.max_rows))
        except Exception:
            lock.release()
            raise

        def work():
            try:
                kwargs = (
                    {}
                    if runtime_factory is None
                    else {"runtime_factory": runtime_factory}
                )
                if is_cse:
                    spec = next(m for m in catalog() if m["id"] == "cse_march1")
                    kwargs.update(
                        profile="corrected_cse_march1",
                        profile_sha256=(
                            snapshot.artifact_sha256 if snapshot else spec["sha256"]
                        ),
                    )
                if snapshot:

                    def pinned_runtime(_):
                        if is_cse:
                            from .profiles import CseRuntime

                            return CseRuntime(
                                snapshot.estimator,
                                snapshot.evidence.calibration["threshold"],
                            )
                        from autoshield.runtime import BehavioralRuntime

                        return BehavioralRuntime(
                            snapshot.estimator,
                            snapshot.evidence.feature_schema.representation,
                            snapshot.evidence.calibration["threshold"],
                        )

                    kwargs["runtime_factory"] = pinned_runtime
                kwargs["version_identity"] = (
                    {
                        "version_id": snapshot.version_id,
                        "sha256": snapshot.artifact_sha256,
                        "profile": body.deployment_profile,
                    }
                    if snapshot
                    else {"mode": "explicit_experimental_model"}
                )
                replay(rid, S, source, **kwargs)
            finally:
                lock.release()

        tasks.add_task(work)
        return {"id": rid, "state": "queued", "mode": "historical_replay"}

    @app.post("/api/searches", status_code=202, dependencies=[Depends(authorized)])
    def start_search(body: SearchRequest, tasks: BackgroundTasks):
        native_job = body.telemetry_profile == "autoshield_native16_v1"
        if native_job:
            from .native_search import approved_dataset, APPROVED_MANIFEST
            try:
                approved_dataset()
                if body.native_dataset_id != APPROVED_MANIFEST:
                    raise ValueError("Manifest is not server approved")
            except (OSError, ValueError, KeyError) as exc:
                raise HTTPException(409, str(exc)) from exc
        elif body.telemetry_profile != "nf_physical14":
            raise HTTPException(409, "No verified adapter registered for this representation")
        elif not search_available():
            raise HTTPException(409, "Configure the approved NF chronological development cache directory on the server.")
        if not lock.acquire(blocking=False):
            raise HTTPException(
                409, "A compute job is already running; single-worker prototype."
            )
        jid = str(uuid.uuid4())
        try:
            with S.begin() as s:
                s.add(SearchJob(id=jid, request=body.model_dump()))
        except Exception:
            lock.release()
            raise

        def work():
            try:
                if search_execution == "process":
                    from .search_supervisor import run_isolated

                    run_isolated(jid, S, url, search_path, artifact_path)
                elif native_job:
                    from .native_search import run_native_search
                    run_native_search(jid, S, None, artifact_path)
                elif body.algorithm == "fixed_reference_bank":
                    run_search(jid, S, search_path, artifact_path)
                else:
                    run_moo_search(jid, S, search_path, artifact_path)
                refresh_registry()
            except Exception as exc:
                import logging

                logging.getLogger(__name__).exception(
                    "Search worker supervision failed"
                )
                with S.begin() as s:
                    job = s.get(SearchJob, jid)
                    if job.state in ("queued", "running", "cancel_requested"):
                        job.state = "failed"
                        job.error = "Worker supervision failed: " + type(exc).__name__
                    s.add(
                        Audit(
                            kind="search_worker_failed",
                            detail={"job_id": jid, "error_type": type(exc).__name__},
                        )
                    )
            finally:
                lock.release()

        tasks.add_task(work)
        return {"id": jid, "state": "queued", "algorithm": body.algorithm}

    @app.get("/api/search-space", dependencies=[Depends(authorized)])
    def search_space():
        spec = specification()
        spec["native_datasets"] = []
        spec["native_search_space"] = {
            "profile": "autoshield_native16_v1", "algorithms": ["fixed_reference_bank", "random", "mopso"],
            "reference_bank": ["StandardScaler + LogisticRegression", "ExtraTrees 32/depth5/all16/balanced"],
            "search_family": "ExtraTrees", "trees": [16, 64], "depth": [3, 8],
            "features": [8, 16], "balanced": [0, 1],
            "selection_operating_point": "Train-tail benign maximum, strict >; not 0.5",
            "selection_rule": "Feasibility, normalized violations, partial AUC, selection size, ordinal",
            "calibration": "Separate frozen session benign maximum; model and threshold hashes locked before final scoring",
            "evaluation_scope": "Previously scored development only; no independent validation or live promotion",
        }
        from .native_search import approved_dataset, APPROVED_MANIFEST
        try:
            approved_dataset()
            spec["native_datasets"] = [{"id": APPROVED_MANIFEST, "name": "CTU Echo Native16 v1 (previously scored development)", "profile": "autoshield_native16_v1", "partition_policy": "Frozen complete fit/selection/calibration/evaluation sessions; row sliders do not subsample native data"}]
        except (OSError, ValueError, KeyError):
            pass
        return spec

    @app.get("/api/searches", dependencies=[Depends(authorized)])
    def searches():
        with S() as s:
            return [
                asdict(j)
                for j in s.scalars(
                    select(SearchJob).order_by(SearchJob.created.desc()).limit(20)
                )
            ]

    @app.get("/api/searches/{jid}", dependencies=[Depends(authorized)])
    def search_detail(jid: str):
        with S() as s:
            j = s.get(SearchJob, jid)
            if not j:
                raise HTTPException(404, "Unknown search job")
            return dict(
                job=asdict(j),
                candidates=[
                    asdict(c)
                    for c in s.scalars(
                        select(SearchCandidate)
                        .where(SearchCandidate.job_id == jid)
                        .order_by(SearchCandidate.ordinal)
                    )
                ],
            )

    @app.post(
        "/api/searches/{jid}/cancel",
        status_code=202,
        dependencies=[Depends(authorized)],
    )
    def cancel_search(jid: str):
        with S.begin() as s:
            if not s.get(SearchJob, jid):
                raise HTTPException(404, "Unknown search job")
            changed = s.execute(
                update(SearchJob)
                .where(SearchJob.id == jid, SearchJob.state.in_(["queued", "running"]))
                .values(state="cancel_requested")
            )
            if not changed.rowcount:
                raise HTTPException(
                    409, "Job is terminal or cancellation is already requested."
                )
            s.add(Audit(kind="search_cancel_requested", detail={"job_id": jid}))
        return {
            "id": jid,
            "state": "cancel_requested",
            "scope": "Cooperative cancellation between bounded fitting/evaluation stages; current fit is not preempted.",
        }

    @app.get("/api/observations", dependencies=[Depends(authorized)])
    def observations(
        alerts_only: bool = False,
        limit: int = Query(100, ge=1, le=500),
        after_id: int = Query(0, ge=0),
    ):
        with S() as s:
            q = select(Observation).where(Observation.id > after_id)
            if alerts_only:
                q = q.where(Observation.alert.is_(True))
            return [
                asdict(x)
                for x in s.scalars(q.order_by(Observation.id.desc()).limit(limit))
            ]

    @app.post("/api/feedback", status_code=201, dependencies=[Depends(authorized)])
    def feedback(body: ReviewRequest):
        from sqlalchemy.exc import IntegrityError

        try:
            with S.begin() as s:
                if not s.get(Observation, body.observation_id):
                    raise HTTPException(404, "Observation not found")
                if s.scalar(
                    select(Feedback).where(
                        Feedback.observation_id == body.observation_id
                    )
                ):
                    raise HTTPException(409, "Observation already reviewed")
                item = Feedback(**body.model_dump())
                s.add(item)
                s.add(
                    Audit(
                        kind="feedback_recorded",
                        detail={
                            "observation_id": body.observation_id,
                            "reviewer": body.reviewer,
                        },
                    )
                )
                s.flush()
                result = asdict(item)
            return result
        except IntegrityError:
            raise HTTPException(409, "Observation already reviewed")

    @app.get("/api/audit", dependencies=[Depends(authorized)])
    def audit():
        with S() as s:
            return [
                asdict(x)
                for x in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(100))
            ]

    @app.get("/api/research", dependencies=[Depends(authorized)])
    def research():
        return {
            "historical_metrics": __import__("json").loads(
                (ROOT / "results/metrics.json").read_text()
            ),
            "literature": (
                __import__("json").loads(
                    (ROOT / "docs/platform/literature_registry.json").read_text()
                )
                if (ROOT / "docs/platform/literature_registry.json").exists()
                else []
            ),
            "scope": "Historical development results; not live network performance.",
        }

    @app.websocket("/api/events")
    async def events(ws: WebSocket):
        await ws.accept()
        try:
            message = await asyncio.wait_for(ws.receive_json(), timeout=5)
            if (
                not isinstance(message, dict)
                or not isinstance(message.get("token"), str)
                or not secrets.compare_digest(
                    message["token"].encode(), secret.encode()
                )
            ):
                await ws.close(code=1008)
                return
            while True:
                await ws.send_json(
                    {"type": "overview", "data": await asyncio.to_thread(overview)}
                )
                from .store import NetworkEvent

                def network_watermarks():
                    with S() as s:
                        return dict(
                            s.execute(
                                select(
                                    NetworkEvent.mode, func.max(NetworkEvent.id)
                                ).group_by(NetworkEvent.mode)
                            ).all()
                        )

                watermarks = await asyncio.to_thread(network_watermarks)
                if watermarks != getattr(ws, "network_watermarks", None):
                    import time

                    before = getattr(ws, "network_watermarks", {})
                    await ws.send_json(
                        {
                            "type": "network_changed",
                            "modes": [
                                m for m in watermarks if watermarks[m] != before.get(m)
                            ],
                            "last_observation_by_mode": watermarks,
                            "server_sent_wall_ns": time.time_ns(),
                            "scope": "Coalesced refresh hint, not a durable per-alert delivery queue",
                        }
                    )
                    ws.network_watermarks = watermarks
                await asyncio.sleep(1)
        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError, ValueError):
            pass

    dist = ROOT / "frontend/dist"
    if dist.is_dir():
        from fastapi.staticfiles import StaticFiles

        app.mount("/", StaticFiles(directory=dist, html=True), name="console")
    return app
