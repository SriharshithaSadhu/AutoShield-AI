"""Bounded synchronous experimental shadow path; never emits alerts."""
import os,time
import numpy as np
from sqlalchemy import select,delete,func
from fastapi import Depends
from .store import ShadowPrediction,asdict
from autoshield.network.native import transform,contract

def install_shadow(app,S,authorized):
    enabled=os.getenv("AUTOSHIELD_SHADOW_AUTHORIZED","")=="1"
    snapshot=None
    if enabled:
        from .native_registry import compliant_native_candidate
        evidence,_=compliant_native_candidate()[0]
        version_id=evidence.version_id
    counts={'completed_flow_attempts':0,'predictions':0,'ineligible':0,'batch_budget_excluded':0}
    def process(session,sensor,data,slot):
        nonlocal snapshot
        if not enabled or data['provenance']['mode']!='live' or data['telemetry_type'] not in ('completed_flow','active_flow'):return
        if slot>=8:
            counts['batch_budget_excluded']+=1;return
        if snapshot is None:
            snapshot=app.state.registry.experimental_snapshot(version_id)
        counts['completed_flow_attempts']+=1;t=time.perf_counter_ns()
        try:
            x=np.asarray([transform(data['data'])],dtype=float)
            score=float(snapshot.estimator.predict_proba(x)[0,1]);threshold=snapshot.evidence.calibration['threshold']
            evidence={'status':'experimental_prediction','score':score,'threshold':threshold,'decision':score>threshold,'artifact_sha256':snapshot.artifact_sha256,'schema_sha256':contract()['schema_sha256'],'processing_ns':time.perf_counter_ns()-t,'production_alerts':0,'training_label':False,'mode':'live'}
            counts['predictions']+=1
        except (ValueError,TypeError,KeyError) as exc:
            counts['ineligible']+=1;evidence={'status':'excluded','reason':str(exc)[:200],'production_alerts':0,'mode':'live'}
        session.add(ShadowPrediction(sensor_id=sensor,observation_id=data['observation_id'],model_id=snapshot.version_id,evidence=evidence));session.flush()
        ids=select(ShadowPrediction.id).order_by(ShadowPrediction.id.desc()).offset(1000)
        session.execute(delete(ShadowPrediction).where(ShadowPrediction.id.in_(ids)))
    app.state.shadow_process=process
    @app.get('/api/native/shadow',dependencies=[Depends(authorized)])
    def status():
        with S() as session:
            rows=[asdict(v) for v in session.scalars(select(ShadowPrediction).order_by(ShadowPrediction.id.desc()).limit(100))]
        return {'enabled':enabled,'authorization':'Explicit server operator environment; disabled by default','model_id':snapshot.version_id if snapshot else None,'counts':counts,'recent':rows,'bounds':{'per_batch_inference_slots':8,'retained_records':1000,'queue':'Synchronous; no additional queue'},'restart':'Disabled unless explicitly configured; counters reset, retained evidence persists','qualification':'Experimental only; no production alerts, labels, escalation or promotion'}
