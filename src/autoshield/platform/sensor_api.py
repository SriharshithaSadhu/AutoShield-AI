"""Per-sensor enrollment, authenticated telemetry ingestion and operator visibility."""

from datetime import datetime, timezone
import hashlib, secrets, time, uuid
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from fastapi import Depends, HTTPException, Header, Query
from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError
from .store import Sensor, SensorEvent, Audit, asdict, RegistryVersion
from .compatibility import assess_sensor_model
from .evidence import CandidateEvidence
from autoshield.sensors import capability, interfaces

EVENT_RETENTION = 50000


class SensorBodyLimit:
    """Bound telemetry body allocation before JSON/Pydantic parsing."""

    def __init__(self, app, max_bytes=131072):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not (
            scope.get("path", "") == "/api/native/offline-inference"
            or (
                scope.get("path", "").startswith("/api/sensors/")
                and (
                    scope["path"].endswith("/telemetry")
                    or scope["path"].endswith("/network-events")
                )
            )
        ):
            return await self.app(scope, receive, send)
        chunks = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_bytes:
                from starlette.responses import JSONResponse

                return await JSONResponse(
                    {"detail": "Sensor payload exceeds 128 KiB limit"}, status_code=413
                )(scope, receive, send)
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {
                "type": "http.request",
                "body": b"".join(chunks),
                "more_body": False,
            }

        await self.app(scope, bounded_receive, send)


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=100)
    adapter: Literal["connection_table_v1"] = "connection_table_v1"
    interface: str = Field(default="loopback", min_length=1, max_length=120)
    authorized_interface: Literal[True]


class ConnectionEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: uuid.UUID
    observed_at: datetime
    local_address: IPvAnyAddress
    remote_address: IPvAnyAddress | None = None
    local_port: int = Field(ge=0, le=65535)
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    transport: Literal["tcp", "udp"]
    connection_state: str = Field(min_length=1, max_length=40)

    @field_validator("observed_at")
    @classmethod
    def aware(cls, value):
        if value.tzinfo is None:
            raise ValueError("Timezone-aware observation time required")
        return value.astimezone(timezone.utc)


class Health(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    collecting: bool
    polls: int = Field(ge=0)
    observed_events: int = Field(ge=0)
    current_sockets: int = Field(ge=0, le=16384)
    collection_errors: int = Field(ge=0)
    state_evictions: int = Field(ge=0)
    last_error: str | None = Field(default=None, max_length=200)
    rss_bytes: int = Field(ge=0)
    process_cpu_s: float = Field(ge=0)
    queue_dropped: int = Field(default=0, ge=0)
    delivery_errors: int = Field(default=0, ge=0)
    queue_depth: int = Field(default=0, ge=0, le=1024)
    packet_drops: None = None
    poll_p95_ms: float | None = Field(default=None, ge=0)
    model_version: None = None
    mode: Literal["telemetry_only"] = "telemetry_only"


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    health: Health
    events: list[ConnectionEvent] = Field(default_factory=list, max_length=64)


def install_sensor_api(app, S, authorized):
    app.add_middleware(SensorBodyLimit)

    @app.get(
        "/api/sensors/{sid}/benchmark-accounting", dependencies=[Depends(authorized)]
    )
    def benchmark_accounting(
        sid: str, expected_accepted: int = Query(ge=0, le=1000000)
    ):
        with S() as s:
            if s.get(Sensor, sid) is None:
                raise HTTPException(404, "Unknown sensor")
            rows = list(
                s.scalars(
                    select(SensorEvent)
                    .where(SensorEvent.sensor_id == sid)
                    .order_by(SensorEvent.id)
                )
            )
            latencies = sorted(
                (
                    datetime.fromisoformat(row.received_at.replace("Z", "+00:00"))
                    - datetime.fromisoformat(row.observed_at.replace("Z", "+00:00"))
                ).total_seconds()
                * 1000
                for row in rows
            )
            k = (len(latencies) - 1) * 0.95 if latencies else 0
            i = int(k)
            return {
                "sensor_id": sid,
                "expected_accepted": expected_accepted,
                "retained_count": len(rows),
                "complete_accounting": len(rows) == expected_accepted,
                "missing_or_pruned": max(0, expected_accepted - len(rows)),
                "poll_start_to_receipt_p95_ms": (
                    latencies[i]
                    + (latencies[min(i + 1, len(latencies) - 1)] - latencies[i])
                    * (k - i)
                    if latencies
                    else None
                ),
                "negative_clock_differences": sum(v < 0 for v in latencies),
                "scope": "All retained socket observations for a dedicated benchmark sensor, bounded by global 50,000 retention. Different-host clocks require synchronization. No packet arrival/alert/browser latency claim.",
            }

    @app.get(
        "/api/sensors/{sid}/compatibility/{version_id}",
        dependencies=[Depends(authorized)],
    )
    def compatibility(sid: str, version_id: str):
        with S() as s:
            sensor = s.get(Sensor, sid)
            if sensor is None:
                raise HTTPException(404, "Unknown sensor")
            version = s.get(RegistryVersion, version_id)
            if version is None:
                raise HTTPException(404, "Unknown model version")
            evidence = CandidateEvidence.model_validate(version.evidence)
            if sensor.adapter != "connection_table_v1":
                return {
                    "status": "incompatible",
                    "compatible": False,
                    "reason": "Network exporter semantic equivalence unverified; no historical inference bridge",
                    "sensor_id": sid,
                    "version_id": version_id,
                }
            return {
                **assess_sensor_model(capability(), evidence.feature_schema),
                "version_id": version_id,
                "sensor_id": sid,
            }

    @app.get("/api/sensor-capabilities", dependencies=[Depends(authorized)])
    def capabilities():
        return {
            "contract": capability(),
            "local_interfaces": interfaces(),
            "processing_modes": {
                "central": "Telemetry ingestion only; ML blocked by exporter incompatibility",
                "edge": "Telemetry-only agent implemented; compatible qualified edge inference pending",
            },
        }

    @app.post("/api/sensors", status_code=201, dependencies=[Depends(authorized)])
    def enroll(body: Enrollment):
        token = secrets.token_urlsafe(32)
        sid = str(uuid.uuid4())
        with S.begin() as s:
            if s.scalar(select(func.count()).select_from(Sensor)) >= 32:
                raise HTTPException(409, "Local prototype enrollment limit reached")
            s.add(
                Sensor(
                    id=sid,
                    name=body.name,
                    adapter=body.adapter,
                    interface=body.interface,
                    token_sha256=hashlib.sha256(token.encode()).hexdigest(),
                )
            )
            s.add(
                Audit(
                    kind="sensor_enrolled",
                    detail={
                        "sensor_id": sid,
                        "interface": body.interface,
                        "authorization": "explicit operator approval",
                    },
                )
            )
        return {
            "id": sid,
            "sensor_token": token,
            "token_notice": "Shown once; keep private in AUTOSHIELD_SENSOR_TOKEN. Server stores SHA256 only.",
            "contract": capability(),
        }

    @app.get("/api/sensors", dependencies=[Depends(authorized)])
    def sensors():
        with S() as s:
            result = []
            for sensor in s.scalars(select(Sensor).order_by(Sensor.created.desc())):
                from .store import SensorSource, NetworkEvent

                spec = s.get(SensorSource, sensor.id)
                d = asdict(sensor)
                d.pop("token_sha256", None)
                age = (
                    (
                        datetime.now(timezone.utc)
                        - datetime.fromisoformat(sensor.last_heartbeat)
                    ).total_seconds()
                    if sensor.last_heartbeat
                    else None
                )
                online = sensor.enabled and age is not None and 0 <= age < 15
                d.update(
                    online=online,
                    heartbeat_age_s=age,
                    observation_count=s.scalar(
                        select(func.count())
                        .select_from(NetworkEvent if spec else SensorEvent)
                        .where(
                            (NetworkEvent.sensor_id if spec else SensorEvent.sensor_id)
                            == sensor.id
                        )
                    ),
                    operational_state=(
                        "credential_disabled"
                        if not sensor.enabled
                        else (
                            "sensor_disconnected"
                            if not online
                            else (
                                "telemetry_only"
                                if sensor.health.get("collecting")
                                else "sensor_stopped"
                            )
                        )
                    ),
                    contract=capability(),
                )
                if spec:
                    d["source_mode"] = spec.mode
                    d["contract"] = {
                        "provider": spec.provider,
                        "fields": [
                            "versioned network observations; see Network intelligence"
                        ],
                        "model_compatibility": {
                            "historical_ml": {
                                "status": "blocked",
                                "reason": "Exporter semantic equivalence unverified; see feature compatibility matrix",
                            }
                        },
                    }
                result.append(d)
            return result

    @app.post("/api/sensors/{sid}/disable", dependencies=[Depends(authorized)])
    def disable(sid: str):
        with S.begin() as s:
            row = s.get(Sensor, sid)
            if row is None:
                raise HTTPException(404, "Unknown sensor")
            row.enabled = False
            s.add(Audit(kind="sensor_disabled", detail={"sensor_id": sid}))
        return {"id": sid, "enabled": False}

    @app.post("/api/sensors/{sid}/telemetry")
    def ingest(sid: str, body: Batch, x_sensor_token: str = Header(default="")):
        started = time.perf_counter()
        accepted = duplicates = 0
        with S.begin() as s:
            sensor = s.get(Sensor, sid)
            digest = hashlib.sha256(x_sensor_token.encode()).hexdigest()
            if (
                not sensor
                or not sensor.enabled
                or sensor.adapter != "connection_table_v1"
                or not secrets.compare_digest(digest, sensor.token_sha256)
            ):
                raise HTTPException(401, "Sensor authentication required")
            # Start the actual SQLite write transaction before nested duplicate
            # savepoints; a later invalid event must roll back the whole batch.
            sensor.last_heartbeat = datetime.now(timezone.utc).isoformat()
            sensor.health = body.health.model_dump(mode="json")
            s.flush()
            for event in body.events:
                if sensor.interface == "loopback" and (
                    not event.local_address.is_loopback
                    or (
                        event.remote_address is not None
                        and not event.remote_address.is_loopback
                    )
                ):
                    raise HTTPException(
                        422, "Enrollment permits loopback observations only"
                    )
                if s.scalar(
                    select(SensorEvent.id).where(
                        SensorEvent.sensor_id == sid,
                        SensorEvent.event_id == str(event.event_id),
                    )
                ):
                    duplicates += 1
                    continue
                try:
                    with s.begin_nested():
                        s.add(
                            SensorEvent(
                                sensor_id=sid,
                                event_id=str(event.event_id),
                                observed_at=event.observed_at.isoformat(),
                                data=event.model_dump(mode="json"),
                            )
                        )
                        s.flush()
                        from .network_api import mirror_socket

                        mirror_socket(s, sensor, event.model_dump(mode="json"))
                    accepted += 1
                except IntegrityError:
                    duplicates += 1
            # Fixed prototype retention: newest 50,000 events across sensors.
            count = s.scalar(select(func.count()).select_from(SensorEvent))
            from .network_api import enforce_retention

            enforce_retention(s)
            pruned = max(0, count - EVENT_RETENTION)
            if pruned:
                from sqlalchemy import delete

                oldest = select(SensorEvent.id).order_by(SensorEvent.id).limit(pruned)
                s.execute(delete(SensorEvent).where(SensorEvent.id.in_(oldest)))
        return {
            "accepted": accepted,
            "duplicates": duplicates,
            "mode": "live_telemetry_only",
            "processing_ms": (time.perf_counter() - started) * 1000,
            "detection_performed": True,
            "ml_inference_performed": False,
            "detection_scope": "Experimental causal fanout heuristic; no qualified ML inference or attack verification",
            "retention_pruned": pruned,
        }

    @app.get("/api/live-observations", dependencies=[Depends(authorized)])
    def events(limit: int = Query(100, ge=1, le=500)):
        with S() as s:
            return [
                asdict(x)
                for x in s.scalars(
                    select(SensorEvent).order_by(SensorEvent.id.desc()).limit(limit)
                )
            ]
