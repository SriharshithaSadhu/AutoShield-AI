# Measured source snapshots

`operational_soak_measured_2026_12_11.py.txt` contains the exact loaded runner source for the successful 600-second retry. Its SHA256 matches `implementation_sha256` in the saved report. It is archival source, not a launcher to run in this directory. For exact reproduction, restore it to its original `tools/operational_soak.py` path in an isolated checkout and retain explicit loopback authorization.

The archived runner measures the Windows API launcher under the misleading `api_rss_bytes` key. That series is excluded from resource claims. The current runner separates launcher and recursive worker-tree RSS; do not retroactively substitute that prepared correction for historical measurements.

Git newline conversion is disabled for these snapshots so the loaded-source byte hash survives Windows/Linux checkout. Other recorded raw implementation hashes describe the measured files, including their line endings; schema fingerprints are separately defined by their canonical contracts.
