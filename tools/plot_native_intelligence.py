"""Measured plots; deterministic and live scopes are deliberately separate."""
from pathlib import Path
import json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
ROOT=Path(__file__).resolve().parents[1]
def main():
    folder=ROOT/'docs/platform';out=folder/'images';out.mkdir(exist_ok=True)
    d=json.loads((folder/'ingestion_batch_dedup_comparison_v1.json').read_text())
    live=json.loads((folder/'ingestion_readiness_dedup_v1_comparison.json').read_text())
    fig,axs=plt.subplots(1,3,figsize=(13,4),layout='constrained')
    labels=['Off 1','On 2','On 3','Off 4'];colors=['#64748b','#0d9488','#0d9488','#64748b']
    axs[0].bar(labels,[v['sql']['SELECT'] for v in d['trials']],color=colors);axs[0].set(ylabel='SELECT statements / identical 1,987 events',title='Deterministic ASGI replay')
    axs[1].bar(labels,[v['server_p95_ms'] for v in live['trials']],color=colors);axs[1].set(ylabel='Request processing p95 (ms)',title='Actual loopback: server cost')
    axs[2].bar(labels,[v['raw_drops'] for v in live['trials']],color=colors);axs[2].set(ylabel='Raw-detail records dropped',title='Actual loopback: losses persist')
    for ax in axs:ax.set_ylim(bottom=0);ax.tick_params(axis='x',rotation=25)
    fig.suptitle('Bounded batch identity lookup — two trials per condition, no statistical or lossless claim')
    fig.savefig(out/'native-reliability-ingestion.png',dpi=160);plt.close(fig)
    service=json.loads((folder/'native_service_development_audit_v1.json').read_text())
    fig,ax=plt.subplots(figsize=(7,4),layout='constrained')
    for offset,pattern,color in ((-.18,'NTP','#f59e0b'),(.18,'DNS','#0d9488')):
        vals=[sum(v['rows'] for name,v in service['partitions'][role]['family_groups'].items() if name.endswith('-'+pattern)) for role in ('fit','selection','calibration')]
        bars=ax.bar([i+offset for i in range(3)],vals,width=.35,label=pattern,color=color)
        ax.bar_label(bars,padding=3)
    ax.set(xticks=range(3),xticklabels=['Fit','Selection','Calibration'],ylabel='Admitted publisher-labeled service flows',title='Development service coverage: NTP is almost absent',ylim=(0,1900));ax.legend()
    fig.savefig(out/'native-service-coverage-development.png',dpi=160);plt.close(fig)
if __name__=='__main__':main()
