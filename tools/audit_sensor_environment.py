"""Read-only capture dependency/privilege inventory; installs nothing."""

from pathlib import Path
import argparse, datetime, json, platform, shutil, subprocess, sys
import psutil
from autoshield.network.providers import tshark_binary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--output", type=Path, default=Path("docs/platform/sensor_environment.json")
    )
    a = p.parse_args()
    admin = None
    driver = None
    if sys.platform == "win32":
        import ctypes

        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        r = subprocess.run(
            ["sc.exe", "query", "npcap"],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        driver = {
            "query_return_code": r.returncode,
            "installed": (
                False if r.returncode == 1060 else True if r.returncode == 0 else None
            ),
        }
    out = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "os": platform.platform(),
        "capture_tools": {
            n: (
                tshark_binary()
                if n == "tshark"
                else (
                    str(
                        Path(tshark_binary()).with_name(
                            "dumpcap.exe" if sys.platform == "win32" else "dumpcap"
                        )
                    )
                    if n == "dumpcap"
                    and tshark_binary()
                    and Path(tshark_binary())
                    .with_name("dumpcap.exe" if sys.platform == "win32" else "dumpcap")
                    .is_file()
                    else shutil.which(n)
                )
            )
            for n in ["tshark", "dumpcap", "zeek", "suricata", "pktmon"]
        },
        "npcap_service": driver,
        "process_is_windows_administrator": admin,
        "interfaces": list(psutil.net_if_addrs()),
        "selected_adapter": "read_only_inventory_no_capture",
        "scope": "Read-only inventory. No driver installation, packet capture, firewall change or privilege escalation. Socket-table collection is available but is not a complete flow exporter.",
    }
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
