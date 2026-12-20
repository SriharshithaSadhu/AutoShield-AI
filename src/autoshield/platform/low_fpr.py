"""Versioned low-FPR diagnostics and NP order-statistic calibration.

NP cutoff follows Tong/Feng/Li (2018); not a new algorithm. Any risk statement
requires independent exchangeable calibration samples and an unchanged benign
score distribution, not established for these dependent network observations.
"""
import math
import numpy as np
from scipy.stats import binom
from sklearn.metrics import roc_auc_score

def cutoff(benign_scores,policy='maximum',alpha=.001,delta=.05):
    values=np.sort(np.asarray(benign_scores,dtype=float))
    if not len(values) or not np.isfinite(values).all():raise ValueError('Finite benign calibration scores required')
    minimum=math.ceil(math.log(delta)/math.log1p(-alpha));n=len(values)
    k=n;available=n>=minimum
    if policy=='np95' and available:
        lo,hi=1,n
        while lo<hi:
            mid=(lo+hi)//2
            if binom.sf(mid-1,n,1-alpha)<=delta:hi=mid
            else:lo=mid+1
        k=lo
    elif policy not in ('maximum','np95'):raise ValueError('Unknown operating-point policy')
    return {'threshold':float(values[k-1]),'policy':policy,'benign_rows':n,'order_1based':k,'minimum_iid_n':minimum,'iid_nominal_violation_bound':float(binom.sf(k-1,n,1-alpha)),'sample_count_sufficient_under_iid':available,'assumptions_verified':False,'assurance':'No population or shift guarantee established'}

def empirical_recall_at_fpr(y,score,alpha=.001):
    y=np.asarray(y);score=np.asarray(score);b=np.sort(score[y==0]);a=score[y==1]
    if not len(b) or not len(a):return None
    allowed=int(np.floor(alpha*len(b)));t=b[max(0,len(b)-allowed-1)]
    return {'recall':float((a>t).mean()),'fpr':float((b>t).mean()),'threshold':float(t),'scope':'Retrospective development score discrimination diagnostic; never a deployed threshold or universal feasibility bound'}

def measure(y,score,threshold,families,services):
    y=np.asarray(y);score=np.asarray(score);pred=score>threshold;b=y==0;a=y==1
    tp=int((pred&a).sum());fp=int((pred&b).sum());fn=int((~pred&a).sum());tn=int((~pred&b).sum())
    blocks=[]
    for ix in np.array_split(np.arange(len(y)),10):
        nb=int(b[ix].sum());na=int(a[ix].sum())
        if nb>=20:blocks.append({'benign':nb,'attacks':na,'fpr':float(pred[ix][b[ix]].mean()),'recall':float(pred[ix][a[ix]].mean()) if na else None})
    group={}
    for s in sorted(set(services)):
        mask=(np.asarray(services)==s)&b
        if mask.any():group[str(s)]={'benign':int(mask.sum()),'fp':int(pred[mask].sum()),'fpr':float(pred[mask].mean())}
    family={str(f):{'attacks':int(((np.asarray(families)==f)&a).sum()),'recall':float(pred[(np.asarray(families)==f)&a].mean())} for f in sorted(set(np.asarray(families)[a]))}
    precision=tp/(tp+fp) if tp+fp else 0;recall=tp/(tp+fn) if tp+fn else 0
    return {'rows':len(y),'tp':tp,'tn':tn,'fp':fp,'fn':fn,'recall':recall,'fpr':fp/int(b.sum()) if b.any() else None,'precision':precision,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0,'partial_auc_standardized':float(roc_auc_score(y,score,max_fpr=.001)) if a.any() and b.any() else None,'per_service':group,'per_family':family,'blocks':blocks,'worst_supported_block_fpr':max((v['fpr'] for v in blocks),default=None),'worst_supported_attack_block_recall':min((v['recall'] for v in blocks if v['attacks']>=20),default=recall),'retrospective_discrimination':empirical_recall_at_fpr(y,score)}
