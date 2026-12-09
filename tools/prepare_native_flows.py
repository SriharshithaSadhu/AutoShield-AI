"""Bounded, streaming unlabeled native dataset preparation; no label inference."""

from pathlib import Path
from collections import Counter
import argparse, hashlib, json
from autoshield.network.packets import read_pcap
from autoshield.network.flows import FlowEngine
from autoshield.network.native import contract, transform


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for b in iter(lambda: f.read(1024**2), b""):
            h.update(b)
    return h.hexdigest()


def prepare(source, output, partition, max_packets=100000):
    source = Path(source).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    identity = "pcap-sha256:" + sha(source)
    engine = FlowEngine()
    counts = Counter()
    quality = Counter()
    spec = contract()
    try:
        with (output / "flows.jsonl").open("w", encoding="utf-8") as dest:

            def write(flow):
                try:
                    features = transform(flow)
                    reason = None
                    counts["eligible"] += 1
                except ValueError as exc:
                    features = None
                    reason = str(exc)
                    counts["ineligible"] += 1
                counts["flows"] += 1
                counts[flow["termination"]] += 1
                dest.write(
                    json.dumps(
                        {
                            "flow": flow,
                            "features": features,
                            "profile": spec["profile"],
                            "label": None,
                            "label_status": "unmapped",
                            "partition": partition,
                            "ineligible_reason": reason,
                        }
                    )
                    + "\n"
                )

            for packet in read_pcap(source, identity, max_packets):
                quality.update(packet.quality)
                for flow in engine.observe(packet):
                    write(flow)
            for flow in engine.finish():
                write(flow)
        manifest = {
            "implementation_sha256": {
                name: sha(
                    Path(__file__).resolve().parents[1]
                    / "src/autoshield/network"
                    / name
                )
                for name in ["packets.py", "flows.py", "native.py"]
            },
            "source_identity": identity,
            "source_bytes": source.stat().st_size,
            "schema": spec,
            "configuration": spec["timeouts"],
            "partition_identity": partition,
            "partition_policy": "Operator-declared source partition; no automatic split or train/calibration/evaluation disjointness claim",
            "label_mapping": {
                "status": "unmapped",
                "evidence": None,
                "training_permitted": False,
            },
            "flow_counts": dict(counts),
            "packet_quality": dict(quality),
            "extractor_counters": engine.counters,
            "output_sha256": sha(output / "flows.jsonl"),
            "status": "complete_unlabeled",
            "capture_boundary": "EOF exports partial; no future timer manufactured",
        }
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return manifest
    except BaseException:
        (output / "manifest.json").write_text(
            json.dumps(
                {
                    "status": "incomplete_do_not_train",
                    "source_identity": identity,
                    "schema_sha256": spec["schema_sha256"],
                },
                indent=2,
            )
        )
        raise


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--partition", required=True)
    p.add_argument("--max-packets", type=int, default=100000)
    a = p.parse_args()
    if not 1 <= a.max_packets <= 1000000:
        p.error("Packet budget must be 1..1,000,000")
    print(json.dumps(prepare(a.pcap, a.output, a.partition, a.max_packets), indent=2))
