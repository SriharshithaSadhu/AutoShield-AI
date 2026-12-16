# Experimental Native16 artifacts

These six small, checksum-bound artifacts are the actual first CTU-SME-11 Native16 experiment. They are **unqualified** and never activate a live deployment. Recall/FPR refer only to the conservatively admitted labeled subset of a disjoint capture day on the same device/source. All models fail the original 0.1% FPR cap. No whole-network recall, independent-network validation or statistical assurance is claimed.

Source attribution: Bendl, Valeros and Garcia (2023), CTU-SME-11, Zenodo DOI 10.5281/zenodo.7958259, CC BY 4.0. Raw packets, logs and training memberships remain private. See the frozen protocol and mapping reports under `docs/platform/`.

`results.json` binds each trusted local artifact SHA256, calibrated threshold and experiment identities. Models use the repository's NativeModel class and pinned scikit-learn runtime. Pickle/joblib is code-bearing: only load these repository-controlled, checksum-verified artifacts, never uploads. Registration is evidence availability, not approval or production qualification.
