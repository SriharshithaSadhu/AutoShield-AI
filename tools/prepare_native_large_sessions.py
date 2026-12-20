"""Resource-monitored, resumable per-session native admission. No model scoring."""
from pathlib import Path
import os,sys,json,time,subprocess,hashlib,datetime
import psutil
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path(os.getenv('AUTOSHIELD_CTU_SOURCE','D:/AutoML-MOO/data/ctu_sme11'))
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(2**20),b''):h.update(b)
    return h.hexdigest()
def main():
    import argparse
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--days',nargs='+',default=['2023-02-23','2023-02-24','2023-02-25'],choices=['2023-02-23','2023-02-24','2023-02-25']);args=a.parse_args()
    public=ROOT/'docs/platform/native_sessions_v4';public.mkdir(exist_ok=True)
    private=ROOT/'platform_state/native_sessions_v4';private.mkdir(exist_ok=True)
    source_manifest=json.loads((SOURCE/'echo_pcap_extraction_manifest.json').read_text())
    for day in args.days:
        report=public/(day+'.json');checkpoint=private/(day+'_checkpoint.json')
        if checkpoint.exists():
            saved=json.loads(checkpoint.read_text());path=Path(saved['private_directory'])
            if saved['state']=='verified' and report.exists() and digest(path/'native16_labeled.jsonl')==saved['native_rows_sha256']:
                print('Verified cached session',day,flush=True);continue
        pcap=next((SOURCE/'echo_pcaps'/day).glob('*.pcap'))
        if psutil.disk_usage(str(ROOT)).free<2.5*2**30:raise RuntimeError('Disk reserve: do not start another extraction')
        attempt=private/(day+'_'+str(time.time_ns()));log=private/(attempt.name+'.log')
        env=os.environ.copy();env.update(OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1')
        started=time.monotonic();peak=0;reason=None
        with log.open('wb') as stream:
            child=subprocess.Popen([sys.executable,str(ROOT/'tools/audit_ctu_native_large.py'),'--pcap',str(pcap),'--conn',str(SOURCE/'extracted'/day/'zeek/conn.log.labeled'),'--labels',str(SOURCE/'extracted'/day/'artifacts/labels.config'),'--private',str(attempt),'--output',str(report),'--session','Echo / '+day,'--max-source-mib','1024'],env=env,cwd=ROOT,stdout=stream,stderr=stream)
            while child.poll() is None:
                try:
                    proc=psutil.Process(child.pid);members=[proc]+proc.children(recursive=True)
                    rss=sum(p.memory_info().rss for p in members if p.is_running());peak=max(peak,rss)
                except psutil.NoSuchProcess:pass
                if peak>3072*2**20:reason='rss_budget'
                if psutil.disk_usage(str(ROOT)).free<2*2**30:reason='disk_reserve'
                if time.monotonic()-started>3600:reason='wall_budget'
                checkpoint.write_text(json.dumps({'state':'running','day':day,'pid':child.pid,'private_directory':str(attempt),'elapsed_s':time.monotonic()-started,'peak_rss_bytes':peak,'stop_reason':reason},indent=2),encoding='utf-8')
                if reason:
                    from autoshield.platform.search_supervisor import stop_owned
                    stop_owned(child);break
                time.sleep(1)
        status={'state':'failed','day':day,'private_directory':str(attempt),'return_code':child.returncode,'wall_s':time.monotonic()-started,'peak_rss_bytes':peak,'stop_reason':reason,'source_bytes':pcap.stat().st_size}
        if child.returncode==0 and report.exists():
            r=json.loads(report.read_text());expected=next(v['sha256'] for v in source_manifest['files'] if '/'+day+'/' in v['archive_member'])
            if r['files']['pcap']['sha256']!=expected:raise ValueError('Source checksum changed')
            status.update(state='verified',source_sha256=expected,native_rows_sha256=digest(attempt/'native16_labeled.jsonl'))
        checkpoint.write_text(json.dumps(status,indent=2),encoding='utf-8')
        (public/(day+'_resources.json')).write_text(json.dumps({k:v for k,v in status.items() if k!='private_directory'},indent=2),encoding='utf-8')
        print(status,flush=True)
        if status['state']!='verified':raise RuntimeError('Admission failed; private attempt/log preserved')
if __name__=='__main__':main()
