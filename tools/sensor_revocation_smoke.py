"""Revoke a real local agent credential while it is collecting; no attack test."""

from pathlib import Path
import argparse, datetime, hashlib, json, os, subprocess, sys, time, urllib.request


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--agent-bundle", type=Path, required=True)
    p.add_argument("--agent-python", type=Path, default=Path(sys.executable))
    a = p.parse_args()
    origin = "http://127.0.0.1:8000"
    token = os.environ.get("AUTOSHIELD_API_TOKEN")
    if not token:
        p.error("Set the private local operator token")
    manifest = json.loads(a.agent_bundle.with_suffix(".manifest.json").read_text())
    assert hashlib.sha256(a.agent_bundle.read_bytes()).hexdigest() == manifest["sha256"]

    def api(path, body=None):
        r = urllib.request.Request(
            origin + "/api/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(r, timeout=5) as response:
            return json.load(response)

    enrolled = api(
        "sensors",
        {
            "name": "Actual loopback agent revocation validation",
            "authorized_interface": True,
        },
    )
    sid = enrolled["id"]
    child = subprocess.Popen(
        [
            str(a.agent_python),
            str(a.agent_bundle),
            "--server",
            origin,
            "--sensor-id",
            sid,
            "--seconds",
            "30",
        ],
        env={**os.environ, "AUTOSHIELD_SENSOR_TOKEN": enrolled["sensor_token"]},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        deadline = time.perf_counter() + 10
        while True:
            current = next(s for s in api("sensors") if s["id"] == sid)
            if (
                current["online"]
                and current["health"].get("collecting")
                and current["observation_count"] > 0
            ):
                break
            if child.poll() is not None or time.perf_counter() > deadline:
                raise RuntimeError("Real agent did not become online")
            time.sleep(0.25)
        tick = time.perf_counter()
        api(f"sensors/{sid}/disable", {})
        stdout, stderr = child.communicate(timeout=10)
        elapsed = time.perf_counter() - tick
        report = json.loads(stdout)
        assert (
            child.returncode == 2
            and "HTTP 401" in report["fatal_delivery_error"]
            and report["collector_shutdown_complete"]
        )
        assert next(s for s in api("sensors") if s["id"] == sid)["enabled"] is False
        result = {
            "completed_at": datetime.datetime.now().astimezone().isoformat(),
            "agent_bundle_sha256": manifest["sha256"],
            "online_collection_verified": True,
            "server_revocation_verified": True,
            "agent_exit_code": child.returncode,
            "agent_shutdown_verified": report["collector_shutdown_complete"],
            "fatal_delivery_error": report["fatal_delivery_error"],
            "revoke_to_process_exit_ms": elapsed * 1000,
            "scope": "Actual locally authorized socket agent and HTTP authentication path. Polling/revocation timing is not an intrusion-detection or alert-delivery result. Tokens and individual observations are not exported.",
        }
        target = (
            Path(__file__).resolve().parents[1]
            / "docs/platform/sensor_revocation_results.json"
        )
        target.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        api(f"sensors/{sid}/disable", {})


if __name__ == "__main__":
    main()
