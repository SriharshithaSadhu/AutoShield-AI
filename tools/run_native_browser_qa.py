"""Owned local QA processes; no packet capture; private generated credentials."""

import os, sys, subprocess, secrets, time, json, urllib.request
from pathlib import Path
from autoshield.platform.search_supervisor import stop_owned

ROOT = Path(__file__).resolve().parents[1]


def main():
    private = ROOT / "platform_state" / ("native-ui-" + secrets.token_hex(5))
    private.mkdir()
    env = os.environ.copy()
    env.update(
        AUTOSHIELD_API_TOKEN=secrets.token_urlsafe(32),
        AUTOSHIELD_DATABASE_URL="sqlite:///" + str(private / "state.db"),
        AUTOSHIELD_ARTIFACT_DIRECTORY=str(private / "artifacts"),
        AUTOSHIELD_NATIVE_DATA=str(ROOT / "platform_state/native_dataset_v2"),
        AUTOSHIELD_SEARCH_DATA="D:/AutoML-MOO/data/nf_ton_iot_v3/detection_foundation",
        AUTOSHIELD_E2E_NATIVE="1",
        AUTOSHIELD_E2E_TIMEOUT_MS="180000",
        AUTOSHIELD_E2E_JOB_TIMEOUT_MS="120000",
        AUTOSHIELD_E2E_EXPECT_TIMEOUT_MS="15000",
        OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",
        MKL_NUM_THREADS="1",
    )
    env["AUTOSHIELD_E2E_TOKEN"] = env["AUTOSHIELD_API_TOKEN"]
    processes = []
    try:
        for port in (8000, 5173):
            import socket

            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    raise RuntimeError(
                        "QA port already occupied; do not replace user process"
                    )
        for name, command, cwd in [
            (
                "api",
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "autoshield.platform.api:create_app",
                    "--factory",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8000",
                    "--no-access-log",
                ],
                ROOT,
            ),
            (
                "vite",
                ["cmd", "/c", "npm", "run", "dev", "--", "--host", "127.0.0.1"],
                ROOT / "frontend",
            ),
        ]:
            log = (private / (name + ".log")).open("wb")
            processes.append(
                subprocess.Popen(
                    command,
                    cwd=cwd,
                    env=env,
                    stdout=log,
                    stderr=log,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            )
        for url in ("http://127.0.0.1:8000/health", "http://127.0.0.1:5173"):
            deadline = time.monotonic() + 60
            while True:
                try:
                    with urllib.request.urlopen(url, timeout=2) as r:
                        assert r.status == 200
                    break
                except OSError:
                    if (
                        any(p.poll() is not None for p in processes)
                        or time.monotonic() > deadline
                    ):
                        raise RuntimeError("QA server readiness failed")
                    time.sleep(0.2)
        with (private / "playwright.log").open("wb") as log:
            r = subprocess.run(
                ["cmd", "/c", "npx", "playwright", "test", "native.spec.ts"],
                cwd=ROOT / "frontend",
                env=env,
                stdout=log,
                stderr=log,
                timeout=900,
            )
        report = {
            "exit_code": r.returncode,
            "scope": "Actual local browser against owned API/Vite, approved existing native development manifest and isolated worker; no live accuracy/independent validation claim",
            "output_tail": (private / "playwright.log").read_text(
                encoding="utf-8", errors="replace"
            )[-3500:],
        }
        (ROOT / "docs/platform/native_browser_validation_v2.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        print(json.dumps(report, ensure_ascii=True))
        if r.returncode:
            raise RuntimeError("Browser checks failed; preserve report")
    finally:
        for p in reversed(processes):
            stop_owned(p)


if __name__ == "__main__":
    main()
