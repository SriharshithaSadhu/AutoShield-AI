"""Discover actual hardware; no assumption that the current host is a Pi."""

import argparse, datetime, importlib.metadata, json, platform, shutil, sys
from pathlib import Path
import psutil


def discover():
    model = Path("/proc/device-tree/model")
    thermal = Path("/sys/class/thermal/thermal_zone0/temp")
    packages = {}
    for name in ["numpy", "lightgbm", "scikit-learn", "psutil"]:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    throttling = None
    vcgencmd = shutil.which("vcgencmd")
    if vcgencmd:
        import subprocess

        try:
            r = subprocess.run(
                [vcgencmd, "get_throttled"], capture_output=True, text=True, timeout=2
            )
            throttling = {
                "return_code": r.returncode,
                "output": r.stdout.strip() if r.returncode == 0 else r.stderr.strip(),
            }
        except (OSError, subprocess.TimeoutExpired):
            throttling = {"error": "Read unavailable or timed out"}
    return dict(
        recorded_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        device_tree_model=(
            model.read_bytes().rstrip(b"\0").decode(errors="replace")
            if model.is_file()
            else None
        ),
        architecture=platform.machine(),
        cpu_cores=psutil.cpu_count(),
        ram_bytes=psutil.virtual_memory().total,
        os=platform.platform(),
        python=sys.version,
        storage_free_bytes=shutil.disk_usage(Path.cwd()).free,
        interfaces=list(psutil.net_if_addrs()),
        runtime_packages=packages,
        cpu_percent=psutil.cpu_percent(interval=0.25),
        process_rss_bytes=psutil.Process().memory_info().rss,
        temperature_c=float(thermal.read_text()) / 1000 if thermal.is_file() else None,
        throttling_command_available=shutil.which("vcgencmd") is not None,
        throttling=throttling,
        scope="Discovery only. Execute benchmark_cse_runtime or platform smoke on this actual device for measured inference/throughput. Desktop inventory is not Raspberry Pi evidence.",
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    result = json.dumps(discover(), indent=2)
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(result, encoding="utf-8")
    print(result)
