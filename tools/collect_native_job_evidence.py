"""Sanitized local integration-job ledger; never new independent research results."""
from pathlib import Path
import sqlite3,json,hashlib
ROOT=Path(__file__).resolve().parents[1]
def main():
    jobs=[]
    for folder in sorted((ROOT/'platform_state').glob('native*')):
        db=folder/'state.db'
        if not db.is_file():continue
        c=sqlite3.connect(db)
        try:
            for jid,state,request,result,completed,error in c.execute('select id,state,request,result,completed_candidates,error from search_jobs'):
                request=json.loads(request);result=json.loads(result)
                if request.get('telemetry_profile')!='autoshield_native16_v1':continue
                jobs.append({'id':jid,'state':state,'algorithm':request['algorithm'],'seed':request['seed'],'budget':request['candidate_budget'],'completed_candidates':completed,'error':error,'execution':result.get('execution'),'selection_lock_sha256':result.get('selection_lock_sha256'),'calibration_lock_sha256':result.get('calibration_lock_sha256'),'selected_ordinal':result.get('selected_ordinal'),'qualification':result.get('qualification'),'models':[{'name':r['name'],'artifact_sha256':r['artifact_sha256'],'threshold':r['threshold'],'recall':r['evaluation']['recall'],'fpr':r['evaluation']['fpr']} for r in result.get('results',[])]})
        except sqlite3.OperationalError:pass
        finally:c.close()
    report={'jobs':jobs,'completed_native_candidate_fits':sum(j['completed_candidates'] for j in jobs),'scope':'All saved owned native UI/API integration databases only; repeated experiments on previously scored development. Engineering fixture fits excluded. No independent validation, optimizer superiority or live qualification.'}
    (ROOT/'docs/platform/native_application_jobs_ledger_v2.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print('Saved native integration jobs',len(jobs),'candidate fits',report['completed_native_candidate_fits'])
if __name__=='__main__':main()
