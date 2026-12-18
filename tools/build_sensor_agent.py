"""Build deterministic telemetry-only zipapp; target needs Python + psutil only."""

from pathlib import Path
import argparse, hashlib, json, zipfile


def build(output):
    root = Path(__file__).resolve().parents[1]
    sources = {
        f"autoshield/{n}": (root / "src/autoshield" / n).read_bytes()
        for n in [
            "sensors.py",
            "sensor_agent.py",
            "packet_agent.py",
            "network/__init__.py",
            "network/packets.py",
            "network/flows.py",
            "network/providers.py",
            "network/readiness.py",
            "network/normalize.py",
            "network/native.py",
            "network/windows.py",
        ]
    }
    sources["autoshield/__init__.py"] = (
        b'"""Telemetry-only AutoShield agent bundle; no ML runtime imports."""\n'
    )
    sources["__main__.py"] = (
        b"import sys\nif len(sys.argv)>1 and sys.argv[1]=='packet':\n"
        b"    sys.argv.pop(1)\n    from autoshield.packet_agent import main\n"
        b"else:\n    from autoshield.sensor_agent import main\nmain()\n"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for name, data in sorted(sources.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    result = {
        "format": "autoshield-telemetry-agent-v2",
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "bytes": output.stat().st_size,
        "source_sha256": {n: hashlib.sha256(b).hexdigest() for n, b in sources.items()},
        "target_dependencies": ["Python 3.10 or 3.11", "psutil >=5.9,<8"],
        "inference": "Not included: socket/packet/flow telemetry only; historical models remain incompatible. Live packets require separately installed TShark and capture permissions.",
        "update_policy": "Manual trusted-source distribution; no remote execution or automatic updates. Checksum verifies bytes, not publisher identity.",
    }
    output.with_suffix(".manifest.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--output", type=Path, default=Path("platform_state/autoshield-agent.pyz")
    )
    a = p.parse_args()
    print(json.dumps(build(a.output), indent=2))
