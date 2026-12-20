"""Assemble admitted chronological rows; no model fit or score; no protected data."""
from pathlib import Path
from collections import Counter
import os,json,hashlib
import numpy as np
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path(os.getenv('AUTOSHIELD_CTU_SOURCE','D:/AutoML-MOO/data/ctu_sme11'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def service_map(path):
    result={}
    with path.open(encoding='utf-8') as f:
        for line in f:
            if line.startswith('#fields'):fields=line.rstrip().split('\t')[1:]
            elif not line.startswith('#'):
                r=dict(zip(fields,line.rstrip().split('\t')));tokens=set(r['service'].split(','));name=None
                for token,label in [('ntp','NTP'),('dns','DNS'),('ssl','TLS (not verified HTTPS)'),('http','HTTP'),('dhcp','DHCP'),('ssdp','SSDP')]:
                    if token in tokens:name=label;break
                if name is None:
                    fam=r['detailedlabel'].rsplit('-',1)[-1]
                    name=fam if fam in ('NTP','DNS','DHCP','SSDP') else ('publisher:'+fam if r['label']=='Benign' else 'unknown_service')
                result[r['uid']]=name
    return result

def main():
    destination=ROOT/'platform_state/native_low_fpr_dataset_v4';destination.mkdir(exist_ok=True)
    protocol_path=ROOT/'docs/platform/native_low_fpr_protocol_v4.json';protocol=json.loads(protocol_path.read_text())
    manifest={'profile':'autoshield_native16_v1','protocol_sha256':sha(protocol_path),'partitions':{}};support={};seen=set();previous=-1
    for role,days in protocol['sessions'].items():
        output=destination/(role+'.jsonl');rows=[];identities=[]
        for day in days:
            if day<='2023-02-22':
                private=ROOT/'platform_state/native_sessions_v1'/day;report=ROOT/'docs/platform/native_sessions'/(day+'.json')
            else:
                checkpoint=json.loads((ROOT/'platform_state/native_sessions_v4'/(day+'_checkpoint.json')).read_text())
                if checkpoint['state']!='verified':raise ValueError('Session is not admitted')
                private=Path(checkpoint['private_directory']);report=ROOT/'docs/platform/native_sessions_v4'/(day+'.json')
                if sha(private/'native16_labeled.jsonl')!=checkpoint['native_rows_sha256']:raise ValueError('Cached rows changed')
            audit=json.loads(report.read_text());source_sha=audit['files']['pcap']['sha256'];identities.append({'day':day,'source_sha256':source_sha,'mapping_audit_sha256':sha(report)})
            services=service_map(SOURCE/'extracted'/day/'zeek/conn.log.labeled')
            with (private/'native16_labeled.jsonl').open(encoding='utf-8') as f:
                for line in f:
                    r=json.loads(line);r['local_segment_id']=r['id'];r['id']=hashlib.sha256((source_sha+':'+r['id']).encode()).hexdigest();r['connection_uid']=hashlib.sha256((source_sha+':'+r['connection_uid']).encode()).hexdigest()
                    # Lookup uses original UID before namespacing, never an ML input.
                    original=json.loads(line)['connection_uid'];r.update(day=day,service=services[original])
                    if r['id'] in seen:raise ValueError('Duplicate observation')
                    seen.add(r['id']);rows.append(r)
        rows.sort(key=lambda r:(r['last_ns'],r['id']))
        if min(r['first_ns'] for r in rows)<=previous:raise ValueError('Cross-role chronology overlap')
        previous=max(r['last_ns'] for r in rows)
        if not np.isfinite(np.asarray([r['x'] for r in rows])).all():raise ValueError('Nonfinite native vector')
        with output.open('w',encoding='utf-8') as f:
            for r in rows:f.write(json.dumps(r)+'\n')
        manifest['partitions'][role]={'file':output.name,'sha256':sha(output),'rows':len(rows),'sources':identities,'first_ns':min(r['first_ns'] for r in rows),'last_ns':previous}
        support[role]={'rows':len(rows),'labels':dict(Counter(r['y'] for r in rows)),'benign_services':dict(Counter(r['service'] for r in rows if r['y']==0)),'attack_families':dict(Counter(r['family'] for r in rows if r['y']==1)),'scope':'Admission/support metadata only. Final score/feature distributions not inspected for model selection.'}
    target=destination/'manifest.json'
    if target.exists() and json.loads(target.read_text())!=manifest:raise ValueError('Do not overwrite a different experiment manifest')
    target.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    (ROOT/'docs/platform/native_low_fpr_manifest_v4.json').write_bytes(target.read_bytes())
    (ROOT/'docs/platform/native_service_support_v4.json').write_text(json.dumps(support,indent=2),encoding='utf-8')
    print(support)
if __name__=='__main__':main()
