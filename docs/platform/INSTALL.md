# Installing and operating the prototype

This is an experimental research application. Native models are real and reloadable, but none meets the original FPR target or qualifies for live deployment. See [current evidence](FIRST_NATIVE_2026-12-13.md).

## Personal/local console

Use supported Python 3.10/3.11 and Node.js 22 for the central application/build. In the repository:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[platform]"
cd frontend
npm ci
npm run build
```

Return to the repository root. Generate a private random operator token, set `AUTOSHIELD_API_TOKEN` only in your local environment, and run:

```powershell
.venv\Scripts\python.exe -m uvicorn autoshield.platform.api:create_app --factory --host 127.0.0.1 --port 8000 --workers 1
```

Open `http://127.0.0.1:8000`. The built console is served by FastAPI; Node is not needed to serve that build. Do not reuse a documentation/test token. The operator token is entered in the local access form and held in browser memory. The model registry includes checksum-bound, unqualified Native16 artifacts. Historical and native research results are readable without downloading raw datasets. Reproducing training requires the licensed source files and frozen native protocol, not an arbitrary upload.

Actual packet collection additionally needs an operator-installed TShark and approved capture permissions (Npcap on Windows). Verify `tshark --version` and `tshark -D`. Enrollment does not start capture. Select only an explicitly authorized interface, enroll the sensor and keep its private token out of source control. Current authorization on the development host is **Npcap loopback only**. A normal Wi-Fi client is not a whole-network sensor.

## Central server

For research reproduction, use a fresh isolated checkout/state directory. Set `AUTOSHIELD_CTU_SOURCE` to the approved extracted source root (the default is the original Windows workspace), run `tools/prepare_native_sessions.py`, then `tools/freeze_native_protocol.py`. The fixed `native_model.experiment` entry point reads the admitted private manifest. Published audit files alone are not training data. Preserve existing experiment directories rather than overwriting them. Changing source sessions or policies requires a new frozen protocol and untouched final evaluation.

```powershell
python tools/run_native_experiment.py --dataset platform_state/native_dataset_v2 --output platform_state/my_fresh_native_run
```

This executes the predeclared experiment, not a new search on its final labels. Use the frozen budget/seeds; do not select a new configuration after inspecting final scores and call it independent validation.

The Python runtime, SQL persistence and model dependencies stay central. Use one API worker until durable job ownership/multi-worker coordination is validated. Native models do not activate themselves. The NF browser search needs the separately approved cache configured by `AUTOSHIELD_SEARCH_DATA`; native training also accepts the single server-allowlisted manifest through the existing laboratory and isolated worker. Configure `AUTOSHIELD_NATIVE_DATA` to the verified local `platform_state/native_dataset_v2` directory; the browser receives a manifest ID, never a filesystem path. This dataset is previously scored development evidence. Native jobs use complete frozen partitions; NF row limits do not subsample them. Unsupported manifests/representations are rejected. Controlled offline native inference uses the explicit authenticated versioned endpoint, never production alerts.

Before remote enrollment, configure a trusted HTTPS endpoint and validate its certificate from the sensor. Do not expose the loopback development service or disable certificate verification. Certificates, DNS/reverse proxy, identities and production service management are operator setup requirements, not infrastructure automatically installed here. The current single-operator role, credential lifecycle and prototype services require review before public exposure.

## Remote telemetry-only sensor / Pi

Build the small zipapp with `python tools/build_sensor_agent.py`. The sensor needs a supported Python environment, psutil and separately approved TShark/capture permissions; it does not need the central ML/training libraries. Transfer the bundle and checksum manifest through a trusted channel. Checksums are not publisher signatures.

On the actual Pi: identify model/RAM/architecture/OS/Python first. Preserve and back up existing MicroSD data; do not format or reimage without explicit authorization. If supported, configure headless Wi-Fi and SSH, verify the SSH host key, enroll over trusted HTTPS, store only the per-sensor credential privately and use least-privilege capture. Begin with low-rate authorized telemetry, monitor temperature/throttling and test reconnect/graceful shutdown. No Ethernet, case or cooling is assumed. Training stays central. [Detailed device procedure](EDGE.md).

## Shutdown, retention and troubleshooting

- Stop foreground agents/API with their normal interrupt/stop path. The packet agent drains known parsed packets before final flow/window exports and reports remaining outbound records. Forced termination is not guaranteed lossless cleanup.
- Queues are bounded RAM only; outage/restart can lose data. There is no durable spool. Review collector losses, outbound detail losses, summary losses and kernel-unknown status separately.
- Network observation retention is globally bounded at 50,000 events. Retention may remove supporting evidence; incidents explicitly list missing records. Review/Audit/registry retention is separate and needs an operator policy.
- Private state is under ignored `platform_state/`. Back up SQLite consistently using its backup mechanism or after a clean shutdown, not by copying only a live database while ignoring its WAL.
- A missing tool, unready collector, HTTP rejection or count discrepancy is a failure to investigate, not a safe-network verdict. Revoke/re-enroll a compromised sensor credential; managed in-place rotation and multi-user roles remain incomplete.
- Do not fix driver/service problems by running the full application as administrator/root. Inspect the exact dependency, interface, permissions and private logs first.

For actual Suricata testing, the operator must install it in Ubuntu WSL and review/disable automatic live capture before using a selected interface. First use offline processing of an authorized PCAP with a documented benign integration rule. [Official setup and exact offline commands](PACKET_DATA_AUDIT.md#optional-real-suricata-validation-setup). No privileged setup is silently performed by AutoShield.

## Native laboratory and readiness checks (December 17)

After reproducing/admitting the private dataset, set `$env:AUTOSHIELD_NATIVE_DATA = (Resolve-Path platform_state/native_dataset_v2).Path` before starting the API. Open AutoML laboratory, choose Native16 and its approved manifest, then a bounded reference/random/MOPSO job. Keep original constraints. The reference bank uses logistic regression and ExtraTrees; native searches use ExtraTrees with train-only top 8–16 features. Candidates, progress, cancellation, calibration locks, resource-monitor evidence and rejection reasons are recorded by the existing job system. Jobs never auto-promote. The previously scored development evaluation is explicitly labeled; fresh scientific validation remains blocked under the bounded source protocol.

Native offline inference reports raw-flow transformation, model load, preprocessing/inference, threshold decision and evidence commit separately. It is not a live shadow detector. Its audit stores model/schema/threshold identity and aggregate score evidence, never verified labels. Live shadow inference remains disabled/unimplemented pending an explicit bounded observation source and provenance/retention policy; unqualified artifacts cannot enter production inference.

Agent readiness now distinguishes announcement from packet delivery. TShark startup has a bounded health-aware deadline, not an eight-second success assumption. The owned loopback tools additionally verify benign probe delivery before measured workload timing. Probe counts/timestamps stay in their reports and total captures; workload attempts exclude probes. Reference PCAP header readiness does not establish identical capture boundaries or zero kernel loss. Check each report's collector, summary/detail losses, remaining queues and reference discrepancies. A terminated owned TShark can return code1 on Windows during requested shutdown; distinguish that from pre-readiness failure using stop-request and continuity evidence.

`AUTOSHIELD_BATCH_DEDUP=0` disables the bounded per-batch identity lookup for controlled comparisons; the default is1. It does not disable identity checks, authorization, source validation or database uniqueness. `AUTOSHIELD_BATCH_ENTITY_CACHE` independently controls the prior transaction-local cache. Neither setting enlarges queues or makes RAM buffering durable. Profile results do not include separately attributed Pydantic/authentication/commit costs; uninstrumented residuals remain residuals.

The current systemd WSL prerequisite now has a [reviewable operator-only offline setup](SURICATA_OPERATOR_SETUP.md), with service masking before installation. It has not been executed.
