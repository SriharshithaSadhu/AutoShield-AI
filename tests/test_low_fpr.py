import numpy as np
import pytest
from scipy.stats import binom
from autoshield.platform.low_fpr import cutoff,measure,empirical_recall_at_fpr
@pytest.mark.parametrize('n',[1000,2995,10000])
def test_np_cutoff_sample_requirement_and_minimum_order(n):
    r=cutoff(np.linspace(0,1,n),'np95')
    assert r['minimum_iid_n']==2995
    assert r['assumptions_verified'] is False
    if n<2995:
        assert not r['sample_count_sufficient_under_iid'] and r['order_1based']==n
    else:
        assert binom.sf(r['order_1based']-1,n,.999)<=.05
        assert r['order_1based']==1 or binom.sf(r['order_1based']-2,n,.999)>.05

def test_metrics_keep_false_alarms_and_missed_attacks_in_denominators():
    r=measure(np.array([0,0,1,1]),np.array([.1,.8,.5,.9]),.7,['b','b','a','a'],['dns']*4)
    assert (r['tp'],r['tn'],r['fp'],r['fn'])==(1,1,1,1)
    assert r['recall']==.5 and r['fpr']==.5
    assert r['per_service']['dns']['benign']==2

def test_development_loader_cannot_open_final_roles():
    from tools.run_low_fpr_development_v4 import load
    with pytest.raises(PermissionError):load('evaluation')
    with pytest.raises(PermissionError):load('calibration')
