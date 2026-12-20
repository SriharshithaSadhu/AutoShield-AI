"""Bounded causal development bank. Never loads calibration/evaluation rows."""
from pathlib import Path
from collections import Counter
from io import BytesIO
import os,json,time,hashlib
import numpy as np,joblib,psutil
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_selection import mutual_info_classif
from sklearn.metrics import f1_score
from threadpoolctl import threadpool_limits
from lightgbm import LGBMClassifier
from autoshield.platform.native_model import NativeModel
from autoshield.platform.low_fpr import cutoff,measure
from autoshield.optimization import Dimension,run_pareto_mopso
from autoshield.evaluation import expected_calibration_error
ROOT=Path(__file__).resolve().parents[1]
DATA=ROOT/'platform_state/native_low_fpr_dataset_v4'
OUTPUT=ROOT/'platform_state/native_low_fpr_experiment_v4_stage2'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def load(role):
    if role not in ('fit','selection'):raise PermissionError('Development process cannot load final calibration/evaluation')
    manifest=json.loads((DATA/'manifest.json').read_text());p=DATA/manifest['partitions'][role]['file']
    if sha(p)!=manifest['partitions'][role]['sha256']:raise ValueError('Partition hash mismatch')
    rows=[json.loads(s) for s in p.read_text().splitlines()]
    return np.array([r['x'] for r in rows]),np.array([r['y'] for r in rows]),np.array([r['family'] for r in rows]),np.array([r['service'] for r in rows]),rows
class BudgetStop(BaseException):pass

def main():
    OUTPUT.mkdir(exist_ok=True)
    identity={'manifest_sha256':sha(DATA/'manifest.json'),'protocol_sha256':sha(ROOT/'docs/platform/native_low_fpr_protocol_v4.json')}
    checkpoint=OUTPUT/'development.json'
    saved=json.loads(checkpoint.read_text()) if checkpoint.exists() else {'identity':identity,'records':[],'fit_attempts':0,'pilot_fits':0,'duplicate_proposals':{}}
    if saved['identity']!=identity:raise ValueError('Refuse resuming different experiment')
    x,y,f,services,rows=load('fit');sx,sy,sf,ss,srows=load('selection')
    cut=int(.8*len(y));tx,ty=x[:cut],y[:cut];ix,iy=x[cut:],y[cut:];split=len(sy)//2
    records=saved['records'];started=time.perf_counter();cpu0=sum(psutil.Process().cpu_times()[:2]);peak=0
    def persist():
        saved.update(records=records,wall_current_run_s=time.perf_counter()-started,cpu_current_run_s=sum(psutil.Process().cpu_times()[:2])-cpu0,observed_process_rss_bytes=psutil.Process().memory_info().rss,calibration_loaded=False,evaluation_loaded=False)
        checkpoint.write_text(json.dumps(saved,indent=2),encoding='utf-8')
        (ROOT/'docs/platform/native_low_fpr_development_v4_stage2.json').write_text(json.dumps(saved,indent=2),encoding='utf-8')
    def fit_one(seed,name,config,weight=None):
        identifier=name+'_'+str(seed)+'_'+hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()[:10]
        cached=next((r for r in records if r['id']==identifier),None)
        if cached:
            if sha(OUTPUT/cached['artifact'])!=cached['artifact_sha256']:raise ValueError('Cached model changed')
            return cached
        saved['fit_attempts']+=1;persist();t=time.perf_counter()
        ranking=np.argsort(-mutual_info_classif(tx,ty,random_state=seed));indices=ranking[:config.get('features',16)]
        if name=='logistic':est=make_pipeline(StandardScaler(),LogisticRegression(class_weight='balanced',max_iter=1000,random_state=seed))
        elif name=='lightgbm':est=LGBMClassifier(n_estimators=64,max_depth=5,num_leaves=15,learning_rate=.05,class_weight='balanced',n_jobs=1,verbosity=-1,random_state=seed)
        else:est=ExtraTreesClassifier(n_estimators=config.get('trees',32),max_depth=config.get('depth',5),class_weight='balanced' if config.get('balanced',1) else None,random_state=seed,n_jobs=1)
        try:
            if weight is not None:est.fit(tx[:,indices],ty,sample_weight=weight)
            else:est.fit(tx[:,indices],ty)
            fit_s=time.perf_counter()-t;model=NativeModel(est,indices)
            internal=cutoff(model.predict_proba(ix[iy==0])[:,1])
            score=model.predict_proba(sx)[:,1]
            old=measure(sy,score,internal['threshold'],sf,ss)
            policies={}
            for policy in ('maximum','np95'):
                op=cutoff(score[:split][sy[:split]==0],policy)
                m=measure(sy[split:],score[split:],op['threshold'],sf[split:],ss[split:])
                policies[policy]={'operating_point':op,'metrics':m}
            model.threshold=internal['threshold'];artifact=OUTPUT/(identifier+'.joblib');joblib.dump(model,artifact,compress=3)
            timings=[]
            for _ in range(9):
                t0=time.perf_counter();model.predict_proba(sx);timings.append((time.perf_counter()-t0)*1000/len(sx))
            size=artifact.stat().st_size/2**20;lat=float(np.percentile(timings,95));violations={'recall':max(0,(.5-old['recall'])/.5),'fpr':max(0,(old['fpr']-.001)/.001),'size':max(0,(size-1.5)/1.5),'latency':max(0,(lat-5)/5)}
            pred=score>internal['threshold']
            record={'id':identifier,'seed':seed,'name':name,'config':config,'artifact':artifact.name,'artifact_sha256':sha(artifact),'fit_s':fit_s,'internal_operating_point':internal,'selection_original':old,'selection_v4':policies,'model_mib':size,'batch_p95_ms_per_row':lat,'metrics':{'weighted_f1':float(f1_score(sy,pred,average='weighted')),'macro_f1':float(f1_score(sy,pred,average='macro')),'top_label_ece':expected_calibration_error(sy,score>.5,np.column_stack([1-score,score])),'p95_latency_ms_per_row':lat,'serialized_size_mb':size,'mean_fit_seconds':fit_s},'feasibility':{'feasible':not any(violations.values()),'normalized_violations':violations}}
            np.savez_compressed(OUTPUT/(identifier+'_selection_scores.npz'),scores=score)
        except Exception as exc:record={'id':identifier,'seed':seed,'name':name,'config':config,'error':type(exc).__name__+': '+str(exc),'wall_s':time.perf_counter()-t}
        records.append(record);persist();print(identifier,record.get('selection_original',{}).get('recall'),record.get('selection_original',{}).get('fpr'),record.get('error'),flush=True)
        return record
    with threadpool_limits(limits=1):
        for seed in (43,44):
            config={'trees':32,'depth':5,'features':16,'balanced':1}
            fit_one(seed,'logistic',config);fit_one(seed,'fixed_tree',config);fit_one(seed,'lightgbm',config)
            # Group labels are used only to weight training examples, never as input features.
            groups=[(int(ty[i]),rows[i]['day'],rows[i]['service'] if ty[i]==0 else rows[i]['family']) for i in range(cut)];counts=Counter(groups)
            weights=np.array([1/counts[g] for g in groups]);
            for label in (0,1):weights[ty==label]/=weights[ty==label].mean()
            weights=np.clip(weights,.1,20)
            fit_one(seed,'group_weighted',config,weights)
            pilot_path=OUTPUT/('hard_pilot_'+str(seed)+'.joblib')
            if not pilot_path.exists():
                saved['fit_attempts']+=1;saved['pilot_fits']+=1;persist()
                pilot=ExtraTreesClassifier(n_estimators=32,max_depth=5,class_weight='balanced',random_state=seed,n_jobs=1)
                boundary=int(.6*len(y));pilot.fit(x[:boundary],y[:boundary]);joblib.dump(pilot,pilot_path,compress=3)
            pilot=joblib.load(pilot_path);boundary=int(.6*len(y));hard=pilot.predict_proba(tx[boundary:])[:,1];benign=ty[boundary:]==0
            weights=np.ones(cut);threshold=np.quantile(hard[benign],.9) if benign.any() else 1
            weights[np.arange(boundary,cut)[benign&(hard>=threshold)]]=5
            fit_one(seed,'hard_negative',config,weights)
            dims=[Dimension('trees',16,64,'int'),Dimension('depth',3,8,'int'),Dimension('features',8,16,'int'),Dimension('balanced',0,1,'int')]
            for algorithm in ('random','mopso'):
                name=algorithm;budget=7;proposals=0
                if algorithm=='random':
                    rng=np.random.default_rng(seed);unique=set()
                    while len(unique)<budget:
                        c={d.name:d.decode(v) for d,v in zip(dims,rng.random(len(dims)))};key=json.dumps(c,sort_keys=True)
                        if key in unique:continue
                        unique.add(key);fit_one(seed,name,c)
                else:
                    seen=[]
                    def evaluate(c):
                        r=fit_one(seed,name,c);seen.append(r['id'])
                        if 'error' in r:raise ValueError(r['error'])
                        return r
                    def propose(c,cached):
                        nonlocal proposals
                        if len(set(seen))>=budget:raise BudgetStop()
                        proposals+=1
                    try:run_pareto_mopso(evaluate,dims,particles=4,iterations=16,seed=seed,archive_size=16,on_proposal=propose,output_path=OUTPUT/('mopso_'+str(seed)+'.json'))
                    except BudgetStop:pass
                    saved['duplicate_proposals'][str(seed)]=proposals-len(set(seen))
        persist()
    valid=[r for r in records if 'error' not in r]
    def old_key(r):return (not r['feasibility']['feasible'],sum(r['feasibility']['normalized_violations'].values()),-r['selection_original']['partial_auc_standardized'],r['model_mib'],r['id'])
    def robust_key(item):
        r,policy=item;m=r['selection_v4'][policy]['metrics'];resource=r['model_mib']<=1.5 and r['batch_p95_ms_per_row']<=5
        feasible=resource and m['recall']>=.5 and m['fpr']<=.001
        return (not feasible,max(0,(m['fpr']-.001)/.001)+max(0,(.5-m['recall'])/.5),m['worst_supported_block_fpr'],-m['worst_supported_attack_block_recall'],-m['recall'],-m['partial_auc_standardized'],r['model_mib'],r['id'],policy)
    choices=[]
    for seed in (43,44):
        bank=[r for r in valid if r['seed']==seed];old=min(bank,key=old_key);new,policy=min(((r,p) for r in bank for p in ('maximum','np95')),key=robust_key)
        choices.extend([{'rule':'original','seed':seed,'candidate_id':old['id'],'calibration_policy':'maximum'},{'rule':'low_fpr_v4','seed':seed,'candidate_id':new['id'],'calibration_policy':policy}])
    lock={'identity':identity,'development_report_sha256':sha(checkpoint),'choices':choices,'calibration_loaded':False,'evaluation_loaded':False,'scope':'Candidate/policy choices frozen on development only. No population or independent live qualification.'}
    lock_path=OUTPUT/'selection_lock.json'
    if lock_path.exists() and json.loads(lock_path.read_text())!=lock:raise ValueError('Existing lock differs; do not silently reselection')
    lock_path.write_text(json.dumps(lock,indent=2),encoding='utf-8');(ROOT/'docs/platform/native_low_fpr_selection_lock_v4_stage2.json').write_bytes(lock_path.read_bytes());print('LOCKED',choices,flush=True)
if __name__=='__main__':main()
