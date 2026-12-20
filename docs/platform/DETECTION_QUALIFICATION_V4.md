# Native held-out qualification checkpoint

Seven prelocked model comparisons were evaluated once on February25 after separate February24 calibration. One meets the unchanged observed operating requirements: **86.69% recall, 0.000% FPR**, 22216 serialized bytes, and 0.201443ms/row batch32 p95 inference.

Confusion counts: TP1479, TN2599, FP0, FN227. All attacks are publisher-labeled Discovery. This is a same-device chronological admitted subset, not independent-network or live validation. Metadata inspection was disclosed before development; this session had not previously been scored by Native16. Model and threshold locks were persisted before final scoring. No changes were made after these results.

The stage1 and stage2 budgets total40 actual fits, including pilots and cross-optimizer repetitions; this does not mean40 globally distinct configurations. The new selection policy selected a different seed44 candidate that passed held-out requirements. This single experiment does not establish general superiority of the policy or MOPSO.

A critical correction: previous NTP1/0/0 figures counted publisher label suffixes. Zeek service metadata identifies many vendor-labeled NTP connections. The new fitting set includes860 admitted Zeek-NTP rows. On selection, fixed trees falsely flagged380 Amazon and5 Akamai benign rows while flagging no Zeek-NTP rows. Missing protocol-wide NTP coverage was therefore an incomplete explanation.

Calibration contains2298 benign rows, below the2995 IID zero-error sample requirement for nominal0.1% risk at95% confidence. Dependence and distribution shift further invalidate unconditional assurance. Qualification B is observed compliance; C statistical assurance and D independent live qualification remain false. No automatic promotion occurred.

## Reproduction and evidence

Run prepare_native_large_sessions.py, assemble_native_low_fpr_v4.py, run_low_fpr_development_v4.py and the separately frozen stage2 executable. evaluate_locked_native_v4.py refuses repeated final scoring. Existing protocols, source extraction rules, artifacts and protected473085 UNSW observations are preserved.

See native_low_fpr_protocol_v4.json, native_low_fpr_stage2_plan_v4.json, native_low_fpr_calibration_lock_v4.json and native_low_fpr_heldout_v4.json for exact identities and full per-service, per-family and chronological-block results. Native live shadow inference, registry integration of this new evidence, raw-flow serving benchmarks, additional capture/device validation and publication novelty assessment remain outstanding.
