# CSE integration and model lifecycle checkpoint

## Working implementation

The application supports two intentionally incompatible telemetry profiles: native NF flow/hybrid scoring and the corrected-CSE March 1 six-field detector. Duration is milliseconds in the NF adapter and microseconds in CSE. No missing fields are invented or converted across exporters. Labels, attack families and reference predictions are opened by the verifier only after inference completes; inference reads only checked feature, completion-time and endpoint metadata arrays.

The historical CSE runner did not save a model. `tools/prepare_cse_profile.py` reconstructed its single fixed 60-tree/15-leaf LightGBM configuration and original tolerance threshold, using its original chronological partitions and seed. This is not an original-binary identity claim or a new model search. The reconstruction matches every recorded evaluation chunk's confusion counts. Model SHA256: `4aaed3b4ee9c09137b519387aa1670e59144574eb55cc62a9d9bda017ebfcb19`.

## Detection evidence

| Quantity | Actual historical/application evaluation |
|---|---:|
| Entire corrected capture | 6,551,401 rows |
| Evaluation third | 2,191,401 rows |
| Benign / attack support | 2,174,780 / 16,621 |
| False positives / true positives | 2,061 / 15,347 |
| Attack recall | 92.3350% |
| Pooled FPR | 0.0947682% |
| Precision / F1 | 88.1606% / 90.1995% |
| Worst completion-ordered ~20k-flow chunk FPR | 2.32% |
| NMAP detections | 15,346 / 16,586 |
| Communication Victim Attacker detections | 1 / 35 |
| Application/reference score discrepancy | Zero across all 2,191,401 rows |

This is the previously evaluated same-capture final third, not independent-network validation. The total capture size must not be described as the evaluation size. The original pooled FPR cap is 0.1%; no separate worst-window cap was specified, and none was silently invented to qualify the profile. Tail risk and family failure remain visible.

The source CSV SHA256 is `55b29d7b05cbe04192d31bdfe23e6c900c40d2497e26b21916e85c3cd64fc9e8`. Its verified corrected archive CRC was preserved in the reconstruction record. Source: [corrected CSE release](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CSECICIDS2018_improved.zip), [publisher correction code](https://github.com/GintsEngelen/CNS2022_Code). Raw telemetry and local SQL observations are not redistributed.

## Qualification and lifecycle

`evidence.py` defines typed schema, provenance, calibration, evaluation counts, per-family/worst-window results, uncertainty and environment-specific resources. Qualification exposes observed compliance separately from missing requirements. Historical qualification authorizes only the measured replay profile; it carries no population or future-traffic guarantee. Live qualification additionally requires independent-network evidence, collector-arrival verification and justified statistical operating-point evidence. No current model meets those live requirements.

`lifecycle.py` archives checksum-addressed weights, verifies feature definitions and dimensions, requires explicit approval/reason, checks the expected deployment revision, updates the active pointer transactionally and preserves the previous version. Rollback revalidates evidence and artifact integrity. Each approved replay captures its own model snapshot; later switches do not mutate that job's weights or behavioral history. No real detector was automatically activated by the tests.

The UI exposes profile-specific eligibility, reasons, per-family results, approval controls and switch history. Model alarms remain unverified observations. The legacy NF rejection view is retained.

## Reproduction

Install the dependencies in [QUICKSTART.md](QUICKSTART.md). With the existing audited research archive available:

```powershell
python tools/prepare_cse_profile.py --research-root 'D:\AutoML-MOO' --output 'D:\AutoML-MOO\data\cse_corrected\application_march1'
python tools/validate_cse_application.py --directory 'D:\AutoML-MOO\data\cse_corrected\application_march1'
python tools/benchmark_cse_runtime.py --directory 'D:\AutoML-MOO\data\cse_corrected\application_march1'
python -m pytest tests -q
```

The preparation tool deliberately requires the frozen research source, protocol and correction audit. It is not a generic CSV converter. The validator explicitly raises its server budget for the complete evaluation; interactive requests remain capped at 10,000 flows. Configure `AUTOSHIELD_CSE_REPLAY_DIRECTORY` and start the backend/frontend as documented. For an approved version choose the historical profile in Model registry, inspect evidence, enter an approval reason and tick approval; then choose the approved historical profile version in replay. Live approval remains blocked.

## Scope still pending

Actual optimizer-backed application jobs remain the next integration milestone. The laboratory currently executes a two-configuration reference bank, not full MOPSO/random-search feature/classifier optimization. Existing research optimizer sources remain preserved. No optimizer-superiority or new-algorithm claim is made. Live sensors, independent network qualification, autonomous adaptation, Pi measurements and executed Docker/PostgreSQL validation remain pending. Protected 473,085 UNSW observations were not scored.

Resource numbers and test outcomes are recorded in the linked machine-readable records; desktop service timing excludes collector/exporter, SQL, network and browser delivery and must not be described as end-to-end live alert latency.

The recorded uninterrupted integrated replay took **117.16 seconds** of replay wall time, with **334,422,016 bytes** peak process working set, **1.280 ms** p95 inference batch and **8.235 ms** p95 persistence batch. The isolated service rerun measured **0.1295 ms** p95 across 2,500 observations after 500 warmups. Earlier complete runs ranged from about 159 to 258 seconds under different host load; these are engineering observations, not a controlled throughput comparison or a guaranteed deadline.

**December 3 follow-up:** the stronger verifier explicitly compared every persisted alarm against the reference score/threshold and saved the threshold/schema fingerprint. All 2,191,401 scores and decisions matched. That run spanned a long host/session interruption (about 111,839 seconds replay elapsed versus 160.25 process CPU seconds); its wall timing is flagged as unsuitable for active-throughput claims. The previous uninterrupted measurement is preserved separately, rather than silently replacing or hiding the interrupted record. Qualification now rejects application evidence bound to a different operating threshold or feature schema.

The active portable Python suite passed **38 tests**. The first unrestricted pytest discovery also collected archived experiment scripts that require unpublished relative data paths, producing three setup errors. Default discovery now explicitly targets the maintained `tests/` suite, matching CI; the archived scripts are preserved rather than silently rewritten. Browser checks cover native NF replay, CSE replay/qualification and the reference search. Artifact mutation, schema/threshold identity, stale approvals, rollback/restart and approved replay snapshots are covered by contract tests. Fixture activation does not qualify a real detector.

- [CSE provenance/reconstruction](cse_profile_reconstruction.json)
- [Full application replay and resource measurements](cse_application_validation.json)
- [Earlier uninterrupted application measurement](cse_application_validation_uninterrupted.json)
- [Single-flow desktop service benchmark](cse_service_benchmark.json)
- [Literature-to-implementation matrix](METHOD_IMPLEMENTATION.md)
