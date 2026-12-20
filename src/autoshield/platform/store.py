"""Small transactional persistence layer, shared by SQLite local mode and PostgreSQL."""

from datetime import datetime, timezone
from sqlalchemy import (
    create_engine,
    ForeignKey,
    String,
    JSON,
    Boolean,
    Float,
    Integer,
    BigInteger,
    Text,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool


def now():
    return datetime.now(timezone.utc).isoformat()


class Base(DeclarativeBase):
    pass


class Sensor(Base):
    __tablename__ = "sensors"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    adapter: Mapped[str] = mapped_column(String(50), default="connection_table_v1")
    interface: Mapped[str] = mapped_column(String(120))
    token_sha256: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created: Mapped[str] = mapped_column(String(40), default=now)
    last_heartbeat: Mapped[str | None] = mapped_column(String(40), nullable=True)
    health: Mapped[dict] = mapped_column(JSON, default=dict)


class SensorEvent(Base):
    __tablename__ = "sensor_events"
    from sqlalchemy import UniqueConstraint

    __table_args__ = (UniqueConstraint("sensor_id", "event_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"), index=True)
    event_id: Mapped[str] = mapped_column(String(36))
    observed_at: Mapped[str] = mapped_column(String(40))
    received_at: Mapped[str] = mapped_column(String(40), default=now)
    data: Mapped[dict] = mapped_column(JSON)


class SensorSource(Base):
    __tablename__ = "sensor_sources"
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"), primary_key=True)
    mode: Mapped[str] = mapped_column(String(30))
    provider: Mapped[str] = mapped_column(String(50))


class NetworkEvent(Base):
    __tablename__ = "network_events"
    from sqlalchemy import UniqueConstraint, Index

    __table_args__ = (
        UniqueConstraint("sensor_id", "observation_id"),
        Index("network_scope_time", "sensor_id", "mode", "telemetry_type", "event_ns"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"))
    observation_id: Mapped[str] = mapped_column(String(36))
    interface: Mapped[str] = mapped_column(String(120))
    mode: Mapped[str] = mapped_column(String(30))
    telemetry_type: Mapped[str] = mapped_column(String(30))
    event_ns: Mapped[int] = mapped_column(BigInteger)
    received_at: Mapped[str] = mapped_column(String(40), default=now)
    source: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination: Mapped[str | None] = mapped_column(String(45), nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    behavior_candidate: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[dict] = mapped_column(JSON)


class Detection(Base):
    __tablename__ = "security_detections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"), index=True)
    interface: Mapped[str] = mapped_column(String(120))
    mode: Mapped[str] = mapped_column(String(30))
    provider: Mapped[str] = mapped_column(String(80))
    source_kind: Mapped[str] = mapped_column(String(30))
    category: Mapped[str] = mapped_column(String(120))
    source: Mapped[str] = mapped_column(String(45))
    first_ns: Mapped[int] = mapped_column(BigInteger)
    last_ns: Mapped[int] = mapped_column(BigInteger)
    evidence: Mapped[dict] = mapped_column(JSON)


class Incident(Base):
    __tablename__ = "security_incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"))
    mode: Mapped[str] = mapped_column(String(30))
    category: Mapped[str] = mapped_column(String(120))
    source: Mapped[str] = mapped_column(String(45))
    first_ns: Mapped[int] = mapped_column(BigInteger)
    last_ns: Mapped[int] = mapped_column(BigInteger)
    detection_ids: Mapped[list] = mapped_column(JSON, default=list)
    review: Mapped[dict] = mapped_column(JSON, default=dict)


class ObservedAsset(Base):
    __tablename__ = "observed_assets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"))
    interface: Mapped[str] = mapped_column(String(120))
    mode: Mapped[str] = mapped_column(String(30))
    address: Mapped[str] = mapped_column(String(45))
    first_ns: Mapped[int] = mapped_column(BigInteger)
    last_ns: Mapped[int] = mapped_column(BigInteger)
    count: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)


class Relationship(Base):
    __tablename__ = "observed_relationships"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"))
    mode: Mapped[str] = mapped_column(String(30))
    source: Mapped[str] = mapped_column(String(45))
    destination: Mapped[str] = mapped_column(String(45))
    last_ns: Mapped[int] = mapped_column(BigInteger)
    count: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    model: Mapped[str] = mapped_column(String(30))
    mode: Mapped[str] = mapped_column(String(30), default="historical_replay")
    state: Mapped[str] = mapped_column(String(20), default="queued")
    created: Mapped[str] = mapped_column(String(40), default=now)
    processed: Mapped[int] = mapped_column(Integer, default=0)
    alerts: Mapped[int] = mapped_column(Integer, default=0)
    max_rows: Mapped[int] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    timings: Mapped[dict] = mapped_column(JSON, default=dict)


class Observation(Base):
    __tablename__ = "observations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    arrival_ms: Mapped[int] = mapped_column(BigInteger)
    source: Mapped[str] = mapped_column(String(45))
    destination: Mapped[str] = mapped_column(String(45))
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[int] = mapped_column(Integer)
    score: Mapped[float] = mapped_column(Float)
    alert: Mapped[bool] = mapped_column(Boolean, index=True)
    model: Mapped[str] = mapped_column(String(30))


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    observation_id: Mapped[int] = mapped_column(
        ForeignKey("observations.id"), unique=True
    )
    label: Mapped[int] = mapped_column(Integer)
    reviewer: Mapped[str] = mapped_column(String(100))
    evidence: Mapped[str] = mapped_column(Text)
    created: Mapped[str] = mapped_column(String(40), default=now)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(60))
    created: Mapped[str] = mapped_column(String(40), default=now)
    detail: Mapped[dict] = mapped_column(JSON)


class SearchJob(Base):
    __tablename__ = "search_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    state: Mapped[str] = mapped_column(String(24), default="queued")
    created: Mapped[str] = mapped_column(String(40), default=now)
    request: Mapped[dict] = mapped_column(JSON)
    completed_candidates: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class SearchWorker(Base):
    __tablename__ = "search_workers"
    job_id: Mapped[str] = mapped_column(ForeignKey("search_jobs.id"), primary_key=True)
    pid: Mapped[int] = mapped_column(Integer)
    create_time: Mapped[float] = mapped_column(Float)
    host: Mapped[str] = mapped_column(String(255))
    state: Mapped[str] = mapped_column(String(30))


class SearchCandidate(Base):
    __tablename__ = "search_candidates"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("search_jobs.id"), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    configuration: Mapped[dict] = mapped_column(JSON)
    evidence: Mapped[dict] = mapped_column(JSON)


class RegistryVersion(Base):
    __tablename__ = "registry_versions"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(60))
    artifact_sha256: Mapped[str] = mapped_column(String(64))
    schema_sha256: Mapped[str] = mapped_column(String(64))
    evidence: Mapped[dict] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(30), default="evaluation_pending")
    created: Mapped[str] = mapped_column(String(40), default=now)


class ActiveDeployment(Base):
    __tablename__ = "active_deployments"
    profile: Mapped[str] = mapped_column(String(80), primary_key=True)
    version_id: Mapped[str] = mapped_column(ForeignKey("registry_versions.id"))
    previous_id: Mapped[str | None] = mapped_column(
        ForeignKey("registry_versions.id"), nullable=True
    )
    revision: Mapped[int] = mapped_column(Integer, default=1)


class DeploymentEvent(Base):
    __tablename__ = "deployment_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    profile: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(30))
    version_id: Mapped[str] = mapped_column(String(100))
    previous_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    revision: Mapped[int] = mapped_column(Integer)
    actor: Mapped[str] = mapped_column(
        String(100), default="authenticated_local_operator"
    )
    reason: Mapped[str] = mapped_column(Text)
    created: Mapped[str] = mapped_column(String(40), default=now)


def connect(url):
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=5000")
            if ":memory:" not in url:
                connection.execute("PRAGMA journal_mode=WAL")

    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)


def asdict(obj):
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}


class ShadowPrediction(Base):
    __tablename__ = "native_shadow_predictions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sensor_id: Mapped[str] = mapped_column(String(36), index=True)
    observation_id: Mapped[str] = mapped_column(String(100))
    model_id: Mapped[str] = mapped_column(String(100))
    evidence: Mapped[dict] = mapped_column(JSON)
