from autoshield.platform.native_registry import compliant_native_candidate
from autoshield.platform.lifecycle import Registry
from autoshield.platform.store import connect

def test_compliant_artifact_is_registered_without_live_promotion(tmp_path):
    engine,S=connect("sqlite:///"+str(tmp_path/"registry.db"))
    registry=Registry(S,tmp_path/"artifacts")
    evidence,blob=compliant_native_candidate()[0]
    assert len(blob)==22216
    assert evidence.application_validation["qualification_levels"]=={"A":True,"B":True,"C":False,"D":False}
    assert evidence.evaluation.tp==1479 and evidence.evaluation.fp==0
    registry.register(evidence,blob)
    snapshot=registry.experimental_snapshot(evidence.version_id)
    assert snapshot.estimator.threshold==evidence.calibration["threshold"]
    assert not registry.active()
    engine.dispose()
