# Run the AutoShield AI research console

This is a functional local prototype with separate **Live telemetry**, **Replay** and **Research** modes, not a validated live IDS. Live mode observes actual host sockets but cannot supply the historical models' flow features. The NF detectors fail the configured operating point. The corrected-CSE detector has application-verified historical compliance on the measured desktop profile; it has no live qualification. See [live enrollment](LIVE_SENSORS.md), [edge preparation](EDGE.md) and [the latest milestone](MILESTONE_2026-12-03.md).

## Local development

Use Python 3.10 and Node.js 22. From the repository root:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[platform,test]"
```

Configure a **private** token of at least 16 characters in your shell, and a licensed, approved chronological CSV:

```powershell
$env:AUTOSHIELD_API_TOKEN = 'REPLACE_WITH_YOUR_PRIVATE_RANDOM_VALUE'
$env:AUTOSHIELD_REPLAY_CSV = 'D:\your-licensed-data\replay.csv'
$env:AUTOSHIELD_SEARCH_DATA = 'D:\your-licensed-data\detection_foundation'
$env:AUTOSHIELD_CSE_REPLAY_DIRECTORY = 'D:\your-licensed-data\application_march1'
.venv\Scripts\python.exe -m uvicorn autoshield.platform.api:create_app --factory --host 127.0.0.1 --port 8000 --workers 1 --no-access-log --log-level warning
```

The quoted token is a placeholder, not a credential to use. Generate your own random value, do not commit it, and enter it in the console's local operator form. The token stays in browser memory and is lost when the page reloads. Only one local operator role is currently implemented.

The source must satisfy [the completed-flow schema](../data.md) with `FLOW_END_MILLISECONDS`. Do not point it at protected evaluation data. No automatic exporter conversion, arbitrary browser-chosen file access or packet capture is implemented. If no source is configured, replay is unavailable and the rest of the evidence console remains readable.

In a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. The development proxy forwards API and WebSocket requests to the loopback backend. Start a bounded replay, inspect observations, review an event, inspect the model registry and audit trail. The first 10,000 source records are the maximum per request; repeated runs are distinct observations, not deduplicated network coverage.

For a single-origin local build, run `npm run build` in `frontend`, then start/restart the backend. FastAPI serves the resulting console at `http://127.0.0.1:8000` when `frontend/dist` exists.

## Persistence and tests

Default local storage is `platform_state/autoshield.db` (ignored by Git). Runs, predictions, review evidence and audit events persist across restarts. Interrupted in-memory jobs are marked interrupted; there is no automatic job resume. Use one API worker until a durable worker and distributed replay lock are implemented.

```powershell
.venv\Scripts\python.exe -m pytest tests -q
.venv\Scripts\python.exe tools/platform_smoke.py --input 'D:\your-licensed-data\replay.csv' --rows 10000
cd frontend
npm run build
```

The smoke tool performs native inference, persistence and API/WebSocket checks. Its output is an engineering measurement, **not** accuracy, an independent network result or Raspberry Pi evidence. It creates a separate ignored SQLite database and saves aggregate results in `docs/platform/replay_smoke_results.json`.

Browser acceptance tests require the running development frontend/backend and a configured replay source:

```powershell
npx playwright install chromium
$env:AUTOSHIELD_E2E_TOKEN = 'YOUR_LOCAL_SERVER_TOKEN'
npm run test:e2e
```

The acceptance tests start a 10,000-row replay and a bounded reference search, and write local browser artifacts under ignored `frontend/test-results/`. Both configured sources are required. Do not publish screenshots of individual source records. Overview/search screenshots contain aggregate counters only.

## Bounded AutoML jobs

`AUTOSHIELD_SEARCH_DATA` must point at the approved NF-ToN-IoT-v3 cache directory containing `manifest.json`, `train.npz`, `tune.npz`, `calibration.npz` and `evaluation.npz`. This adapter requires the audited boundary/schema contract; it is not a generic uploaded-dataset trainer. Never configure protected UNSW data here.

Choose MOPSO, uniform random or the fixed reference bank in AutoML laboratory. Optimizer jobs support 2–16 unique evaluations, train-only top-k feature selection, LightGBM/Extra Trees, bounded hyperparameters and configurable search constraints. The reference bank retains its two fixed LightGBM configurations/all fourteen features. Limits are checked cooperatively between stages, not by preempting a running fit.

Separate later selection data choose the candidate before benign calibration is loaded. The maximum calibration score defines the winner's threshold; later diagnostic scores do not change selection or calibration. Search metrics use threshold 0.5 before this final calibration. A completed job or selection Pareto point is not a qualified deployment candidate. Inspect actual rejection reasons; the small matched runs failed the original detection operating point.

Jobs, configurations, source hashes, measured scores and rejection reasons persist in SQL; trained research weights persist under ignored `platform_state/candidates/`. Server-owned candidates enter the versioned registry with their actual evidence. Missing evidence and failed detection constraints block promotion. Cancellation is cooperative; interrupted jobs are not silently resumed.

```powershell
.venv\Scripts\python.exe tools/search_smoke.py --cache-directory 'D:\your-licensed-data\detection_foundation'
.venv\Scripts\python.exe tools/benchmark_persistence.py --input 'D:\your-licensed-data\replay.csv' --rows 10000
```

Bulk inserts and SQLite WAL reduce storage overhead. WebSocket database snapshots run outside the event loop; the browser avoids overlapping refresh requests. Quiet server logs avoid excessive retained-terminal access-log output. These measures do not establish a live delivery deadline.

## Docker and PostgreSQL — prepared, not locally validated

Docker is not installed on the development machine used for this milestone; the configuration has not been executed there. Do not call it tested deployment.

When Docker is available, create an ignored `.env` from [.env.example](../../.env.example), set private random operator/database secrets, and point `AUTOSHIELD_REPLAY_DIRECTORY` at a directory containing `replay.csv`. Use URL-safe letters/numbers for the database password in this initial configuration because it is interpolated into a connection URI.

```powershell
docker compose up --build
```

The application binds the host's loopback port 8000; PostgreSQL stays on the Compose network and has a persistent volume. The data mount is read-only. The service runs as a non-root container user. Redis is not required for the initial single-worker prototype.

## What remains unavailable

Live capture, automatic adaptation, safe champion promotion/rollback, full optimizer-backed AutoML, population-quality certification, multi-user authorization, production migrations/retention and genuine Pi measurements are not complete. These are tracked in [the unified roadmap](ROADMAP.md). Do not interpret a polished interface as evidence that these capabilities exist.
