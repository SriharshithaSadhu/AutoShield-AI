"""Calibrate frozen choices, save artifact/threshold locks, then score Feb25 once."""
from pathlib import Path
import json,hashlib,time,datetime
import numpy as np,joblib,psutil
from scipy.stats import beta
from threadpoolctl import threadpool_limits
from autoshield.platform.low_fpr import cutoff,measure
ROOT=Path(__file__).resolve().parents[1];DATA=ROOT/'platform_state/native_low_fpr_dataset_v4';DEV=ROOT/'platform_state/native_low_fpr_experiment_v4_stage2';OUT=ROOT/'platform_state/native_low_fpr_locked_v4'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def load(role,manifest):
    p=DATA/manifest['partitions'][role]['file']
    if sha(p)!=manifest['partitions'][role]['sha256']:raise ValueError('Final source integrity changed')
    rows=[json.loads(s) for s in p.read_text().splitlines()]
    return np.asarray([r['x'] for r in rows]),np.asarray([r['y'] for r in rows]),np.asarray([r['family'] for r in rows]),np.asarray([r['service'] for r in rows])
def main():
    if (OUT/'final_results.json').exists():raise ValueError('Final already scored; use saved report, never tune/re-evaluate')
    OUT.mkdir(exist_ok=True)
    lock=json.loads((DEV/'selection_lock.json').read_text());development=json.loads((DEV/'development.json').read_text());manifest=json.loads((DATA/'manifest.json').read_text())
    if sha(DEV/'development.json')!=lock['development_report_sha256'] or sha(DATA/'manifest.json')!=lock['identity']['manifest_sha256']:raise ValueError('Locked identity mismatch')
    choices=list(lock['choices'])
    for seed in (43,44):
        for name in ('logistic','fixed_tree'):
            r=next(r for r in development['records'] if r['seed']==seed and r['name']==name)
            choices.append({'rule':'fixed_baseline','seed':seed,'candidate_id':r['id'],'calibration_policy':'maximum'})
    choice_lock={'selection_lock_sha256':sha(DEV/'selection_lock.json'),'choices':choices,'baselines':'Predeclared interpretable/fixed baselines both seeds; no final score used'}
    (OUT/'comparison_lock.json').write_text(json.dumps(choice_lock,indent=2),encoding='utf-8')
    cx,cy,cf,cs=load('calibration',manifest);models={};calibrated=[]
    with threadpool_limits(limits=1):
        for choice in choices:
            key=choice['candidate_id']+'_'+choice['calibration_policy']
            if key in models:continue
            r=next(r for r in development['records'] if r['id']==choice['candidate_id'])
            if sha(DEV/r['artifact'])!=r['artifact_sha256']:raise ValueError('Selected artifact changed')
            model=joblib.load(DEV/r['artifact']);op=cutoff(model.predict_proba(cx[cy==0])[:,1],choice['calibration_policy']);model.threshold=op['threshold']
            artifact=OUT/(key+'.joblib');joblib.dump(model,artifact,compress=3);models[key]=model
            calibrated.append({'id':key,'candidate_id':r['id'],'artifact':artifact.name,'artifact_sha256':sha(artifact),'threshold':model.threshold,'calibration':op,'model_bytes':artifact.stat().st_size,'config':r['config'],'seed':r['seed'],'name':r['name']})
        final_lock={'created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'protocol_sha256':sha(ROOT/'docs/platform/native_low_fpr_protocol_v4.json'),'dataset_manifest_sha256':sha(DATA/'manifest.json'),'comparison_lock_sha256':sha(OUT/'comparison_lock.json'),'calibration_source_sha256':manifest['partitions']['calibration']['sha256'],'models':calibrated,'final_scoring_started':False}
        (OUT/'calibration_lock.json').write_text(json.dumps(final_lock,indent=2),encoding='utf-8')
        (ROOT/'docs/platform/native_low_fpr_calibration_lock_v4.json').write_bytes((OUT/'calibration_lock.json').read_bytes())
        # First model evaluation of this held-out role occurs only now.
        ex,ey,ef,es=load('evaluation',manifest);results=[]
        for r in calibrated:
            if sha(OUT/r['artifact'])!=r['artifact_sha256']:raise ValueError('Calibration lock artifact mismatch')
            model=models[r['id']];score=model.predict_proba(ex)[:,1];m=measure(ey,score,model.threshold,ef,es)
            times=[]
            for start in range(0,min(len(ex),32*30),32):
                batch=ex[start:start+32];t=time.perf_counter_ns();model.predict_proba(batch);times.append((time.perf_counter_ns()-t)/1e6/len(batch))
            latency=float(np.percentile(times,95));compliant=m['recall']>=.5 and m['fpr']<=.001 and r['model_bytes']<=1.5*2**20 and latency<=5
            b=m['tn']+m['fp'];fp=m['fp'];iid_upper=float(beta.ppf(.95,fp+1,b-fp)) if fp<b else 1
            results.append(dict(r,heldout=m,batch32_p95_ms_per_row=latency,qualification={'B_heldout_observed_compliance':bool(compliant),'C_statistical_assurance':False,'D_independent_live_qualified':False,'iid_fpr_upper_95pct_illustration':iid_upper,'limits':'Same device/source chronological subset; repeated dependent flows; calibration may lack IID sample sufficiency. No population/live guarantee.'}))
    report={'choices':choices,'protocol_sha256':final_lock['protocol_sha256'],'manifest_sha256':final_lock['dataset_manifest_sha256'],'calibration_lock_sha256':sha(OUT/'calibration_lock.json'),'results':results,'trained_models_stage1_plus_stage2':development['fit_attempts'],'heldout_models':len(results),'heldout_compliant_models':sum(r['qualification']['B_heldout_observed_compliance'] for r in results),'live_qualified_models':0,'process_rss_bytes':psutil.Process().memory_info().rss,'scope':'Once-scored Feb25 Native16 admitted subset. Metadata admission previously disclosed; no prior Native16 model scoring of this session. Calibration/artifacts locked first. Discovery-only attack coverage; no independent network/live assurance. Cached native feature batch32 timing, not packet-to-alert latency.'}
    (OUT/'final_results.json').write_text(json.dumps(report,indent=2),encoding='utf-8');(ROOT/'docs/platform/native_low_fpr_heldout_v4.json').write_bytes((OUT/'final_results.json').read_bytes());print(json.dumps({'heldout_compliant':report['heldout_compliant_models'],'models':len(results),'results':[(r['id'],r['heldout']['recall'],r['heldout']['fpr']) for r in results]},indent=2))
if __name__=='__main__':main()
