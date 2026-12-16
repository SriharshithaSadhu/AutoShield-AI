"""Content-addressed model versions and transactional, explicitly approved switches."""

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
import hashlib, threading, uuid
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from .store import RegistryVersion, ActiveDeployment, DeploymentEvent, Audit, asdict
from .evidence import CandidateEvidence, State, PROFILES, qualify, environment_id


class LifecycleError(ValueError):
    pass


class Conflict(LifecycleError):
    pass


def load_estimator(blob, evidence):
    import joblib

    model = joblib.load(BytesIO(blob))
    from .evidence_sources import schema_for

    if (
        evidence.feature_schema.fingerprint()
        != schema_for(evidence.feature_schema.representation).fingerprint()
    ):
        raise LifecycleError("Incompatible feature definitions or ordering")
    if int(getattr(model, "n_features_in_", -1)) != evidence.feature_schema.dimension:
        raise LifecycleError(
            "Artifact feature dimension does not match the registered schema."
        )
    if evidence.feature_schema.representation == "autoshield_native16_v1" and getattr(
        model, "threshold", None
    ) != evidence.calibration.get("threshold"):
        raise LifecycleError(
            "Native artifact threshold does not match registered evidence"
        )
    return model


@dataclass(frozen=True)
class Snapshot:
    version_id: str
    model_id: str
    artifact_sha256: str
    estimator: object
    evidence: CandidateEvidence


class Registry:
    def __init__(
        self, sessions, directory: Path, loader=load_estimator, environment=None
    ):
        self.S = sessions
        self.directory = directory
        self.loader = loader
        self.environment = environment or environment_id()
        self.lock = threading.RLock()

    def _blob(self, sha):
        # Filename is derived exclusively from a validated cryptographic identity.
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise LifecycleError("Invalid artifact identity")
        try:
            blob = (self.directory / (sha + ".joblib")).read_bytes()
        except OSError as exc:
            raise LifecycleError("Archived model is unavailable") from exc
        if hashlib.sha256(blob).hexdigest() != sha:
            raise LifecycleError("Archived model checksum mismatch")
        return blob

    def experimental_snapshot(self, version_id):
        """Explicit version retrieval; does not activate or qualify a deployment."""
        with self.S() as s:
            v, e, model = self._load(s, version_id)
            return Snapshot(v.id, v.model_id, v.artifact_sha256, model, e)

    def register(self, evidence: CandidateEvidence, blob: bytes):
        if hashlib.sha256(blob).hexdigest() != evidence.artifact_sha256:
            raise LifecycleError("Registration checksum mismatch")
        checked = evidence.model_copy(update={"artifact_integrity": "verified"})
        self.loader(blob, checked)
        with self.lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            path = self.directory / (checked.artifact_sha256 + ".joblib")
            if path.exists():
                self._blob(checked.artifact_sha256)
            else:
                temp = self.directory / (uuid.uuid4().hex + ".tmp")
                temp.write_bytes(blob)
                temp.replace(path)
            with self.S.begin() as s:
                old = s.get(RegistryVersion, checked.version_id)
                if old:
                    if (
                        old.artifact_sha256 != checked.artifact_sha256
                        or old.schema_sha256 != checked.feature_schema.fingerprint()
                        or old.model_id != checked.model_id
                        or old.evidence.get("calibration", {}).get("threshold")
                        != checked.calibration.get("threshold")
                    ):
                        raise Conflict(
                            "A version identity cannot change its artifact, schema, model or operating threshold."
                        )
                    # Server-side evidence refresh only; callers cannot supply
                    # evidence through the HTTP interface.
                    old.evidence = checked.model_dump(mode="json")
                    s.add(
                        Audit(
                            kind="registry_evidence_refreshed",
                            detail={"version_id": checked.version_id},
                        )
                    )
                else:
                    assessment = qualify(
                        checked, PROFILES["desktop_live"], self.environment
                    )
                    s.add(
                        RegistryVersion(
                            id=checked.version_id,
                            model_id=checked.model_id,
                            artifact_sha256=checked.artifact_sha256,
                            schema_sha256=checked.feature_schema.fingerprint(),
                            evidence=checked.model_dump(mode="json"),
                            state=assessment["state"],
                        )
                    )
                    s.add(
                        Audit(
                            kind="candidate_registered",
                            detail={
                                "version_id": checked.version_id,
                                "model_sha256": checked.artifact_sha256,
                            },
                        )
                    )
        return checked.version_id

    def versions(self):
        with self.S() as s:
            result = []
            for v in s.scalars(
                select(RegistryVersion).order_by(RegistryVersion.created.desc())
            ):
                e = CandidateEvidence.model_validate(v.evidence)
                try:
                    self._blob(v.artifact_sha256)
                except (OSError, LifecycleError):
                    e = e.model_copy(update={"artifact_integrity": "invalid"})
                result.append(
                    {
                        **asdict(v),
                        "assessments": {
                            name: qualify(e, p, self.environment)
                            for name, p in PROFILES.items()
                        },
                    }
                )
            return result

    def _load(self, s, version_id):
        v = s.get(RegistryVersion, version_id)
        if not v:
            raise LifecycleError("Unregistered version")
        e = CandidateEvidence.model_validate(v.evidence)
        if (
            e.artifact_sha256 != v.artifact_sha256
            or e.version_id != v.id
            or e.model_id != v.model_id
        ):
            raise LifecycleError("Registered model identity mismatch")
        if e.feature_schema.fingerprint() != v.schema_sha256:
            raise LifecycleError("Registered schema fingerprint mismatch")
        blob = self._blob(v.artifact_sha256)
        model = self.loader(blob, e)
        return v, e, model

    def switch(
        self, profile, version_id, expected_revision, approved, reason, rollback=False
    ):
        if profile not in PROFILES:
            raise LifecycleError("Unknown deployment profile")
        if approved is not True or len(reason.strip()) < 10:
            raise LifecycleError(
                "Explicit approval and a meaningful reason are required"
            )
        try:
            with self.lock, self.S.begin() as s:
                active = s.get(ActiveDeployment, profile)
                revision = active.revision if active else 0
                if revision != expected_revision:
                    raise Conflict(
                        "Deployment changed; refresh the current revision before approval."
                    )
                if rollback:
                    if not active or not active.previous_id:
                        raise Conflict("No previous version is available to roll back.")
                    version_id = active.previous_id
                v, e, model = self._load(s, version_id)
                assessment = qualify(e, PROFILES[profile], self.environment)
                if not assessment["eligible"]:
                    raise LifecycleError(
                        "Candidate is not eligible: " + " ".join(assessment["reasons"])
                    )
                previous = active.version_id if active else None
                if previous == version_id:
                    raise Conflict("Version is already active for this profile")
                new_revision = revision + 1
                if active:
                    changed = s.execute(
                        update(ActiveDeployment)
                        .where(
                            ActiveDeployment.profile == profile,
                            ActiveDeployment.revision == revision,
                        )
                        .values(
                            version_id=version_id,
                            previous_id=previous,
                            revision=new_revision,
                        )
                    )
                    if not changed.rowcount:
                        raise Conflict("Concurrent deployment update rejected")
                else:
                    s.add(
                        ActiveDeployment(
                            profile=profile,
                            version_id=version_id,
                            previous_id=None,
                            revision=new_revision,
                        )
                    )
                v.state = State.DEPLOYED.value
                if previous:
                    other = s.scalar(
                        select(ActiveDeployment).where(
                            ActiveDeployment.profile != profile,
                            ActiveDeployment.version_id == previous,
                        )
                    )
                    if not other:
                        s.get(RegistryVersion, previous).state = State.RETIRED.value
                action = "rollback" if rollback else "promote"
                s.add(
                    DeploymentEvent(
                        profile=profile,
                        action=action,
                        version_id=version_id,
                        previous_id=previous,
                        revision=new_revision,
                        reason=reason.strip(),
                    )
                )
                s.add(
                    Audit(
                        kind="model_" + action,
                        detail={
                            "profile": profile,
                            "version_id": version_id,
                            "previous_id": previous,
                            "revision": new_revision,
                        },
                    )
                )
                return {
                    "profile": profile,
                    "version_id": version_id,
                    "revision": new_revision,
                    "previous_id": previous,
                    "mode": PROFILES[profile].mode,
                }
        except IntegrityError as exc:
            raise Conflict("Concurrent deployment update rejected") from exc

    def active(self):
        with self.S() as s:
            return [asdict(x) for x in s.scalars(select(ActiveDeployment))]

    def history(self):
        with self.S() as s:
            return [
                asdict(x)
                for x in s.scalars(
                    select(DeploymentEvent)
                    .order_by(DeploymentEvent.id.desc())
                    .limit(100)
                )
            ]

    def snapshot(self, profile):
        with self.lock, self.S() as s:
            active = s.get(ActiveDeployment, profile)
            if not active:
                raise LifecycleError("No active version for this profile")
            v, e, model = self._load(s, active.version_id)
            if not qualify(e, PROFILES[profile], self.environment)["eligible"]:
                raise LifecycleError(
                    "Active version no longer has sufficient qualification evidence"
                )
            return Snapshot(v.id, v.model_id, v.artifact_sha256, model, e)
