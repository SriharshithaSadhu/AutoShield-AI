"""Large-session computational variant of the unchanged source mapping rules. Never fits or scores a classifier.

Connection labels are transferred only after unique interval membership AND exact
directional packet/IP-byte accounting. Missing durations remain blockers, not
single-packet connections. Full membership evidence stays in private output.
"""

from pathlib import Path
from collections import defaultdict, Counter
from decimal import Decimal
import argparse, hashlib, json, time, struct, statistics
from autoshield.network.packets import read_pcap
from autoshield.network.flows import FlowEngine
from autoshield.network.native import (
    transform as native_transform,
    contract as native_contract,
)
from autoshield.network.windows import (
    WindowEngine,
    transform as window_transform,
    contract as window_contract,
)

TOLERANCE_NS = 1000  # one published microsecond; fixed before examining outcomes


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024**2), b""):
            h.update(block)
    return h.hexdigest()


def adjacent_frame_repeats(pcap, membership_path):
    """Exact adjacent captured-byte repeats, not inferred retransmissions."""
    counts = Counter()
    multiplicities = Counter()
    run_length = 0
    previous = None
    with (
        Path(pcap).open("rb") as raw,
        Path(membership_path).open(encoding="utf-8") as labels,
    ):
        header = raw.read(24)
        endian = (
            "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        )
        while block := raw.read(16):
            sec, fraction, captured, wire = struct.unpack(endian + "IIII", block)
            if captured > 16 * 1024**2:
                raise ValueError("Oversized frame")
            data = raw.read(captured)
            if len(data) != captured:
                raise ValueError("Truncated frame")
            current = (sec, fraction, data)
            member = json.loads(next(labels))
            counts["source_frames"] += 1
            if current == previous:
                run_length += 1
                counts["adjacent_exact_timestamp_and_captured_byte_repeats"] += 1
                counts["repeat_membership_" + member["membership"]] += 1
                counts["repeat_protocol_" + str(member.get("protocol"))] += 1
                counts["repeat_declared_ip_bytes"] += member.get("ip_bytes") or 0
            else:
                if run_length:
                    multiplicities[run_length] += 1
                run_length = 1
            previous = current
    if run_length:
        multiplicities[run_length] += 1
    return {
        "counts": dict(counts),
        "identical_adjacent_run_multiplicities": dict(multiplicities),
        "scope": "Adjacent full captured-byte and timestamp equality; not retransmission identification, no deduplication or causal attribution",
    }


def ns(value):
    return int(Decimal(value) * 10**9)


def key(proto, a, ap, b, bp):
    return proto, tuple(sorted(((a, int(ap)), (b, int(bp)))))


def load_connections(path):
    rows, index, excluded = [], defaultdict(list), Counter()
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif not line.startswith("#"):
                d = dict(zip(fields, line.rstrip("\n").split("\t")))
                if d["proto"] not in ("tcp", "udp"):
                    excluded["non_tcp_udp_source_connection"] += 1
                    continue
                d["start"] = ns(d["ts"])
                d["end"] = (
                    None if d["duration"] == "-" else d["start"] + ns(d["duration"])
                )
                d["observed"] = [0, 0, 0, 0]
                d["first_observed"] = None
                d["i"] = len(rows)
                k = key(
                    6 if d["proto"] == "tcp" else 17,
                    d["id.orig_h"],
                    d["id.orig_p"],
                    d["id.resp_h"],
                    d["id.resp_p"],
                )
                rows.append(d)
                index[k].append(d)
    for values in index.values():
        values.sort(key=lambda d: d["start"])
        for i, d in enumerate(values):
            # Unknown duration blocks ownership until the next start on this tuple.
            d["possible_end"] = (
                d["end"]
                if d["end"] is not None
                else (values[i + 1]["start"] if i + 1 < len(values) else 2**63 - 1)
            )
    return rows, index, excluded


def candidates(p, index):
    if p.protocol not in (6, 17) or p.source_port is None or p.destination_port is None:
        return []
    return [
        d
        for d in index.get(
            key(p.protocol, p.source, p.source_port, p.destination, p.destination_port),
            [],
        )
        if d["start"] - TOLERANCE_NS <= p.time_ns <= d["possible_end"] + TOLERANCE_NS
    ]


def verified(d):
    fields = ("orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes")
    return (
        d["end"] is not None
        and d["missed_bytes"] == "0"
        and all(d.get(k, "-").isdigit() for k in fields)
        and d["observed"] == [int(d[k]) for k in fields]
        and d["first_observed"] is not None
        and abs(d["first_observed"] - d["start"]) <= TOLERANCE_NS
    )


def run(pcap, conn, labels, private, source_session=None, max_source_mib=100):
    if not 1 <= max_source_mib <= 1024 or pcap.stat().st_size > max_source_mib * 1024**2:
        raise ValueError(
            "Source exceeds declared bounded audit limit (maximum 1024 MiB)"
        )
    started = time.perf_counter()
    rows, index, excluded = load_connections(conn)
    private.mkdir(parents=True, exist_ok=False)
    counts = Counter()
    quality = Counter()
    samples = defaultdict(list)
    previous = None
    uid_counts = Counter(d["uid"] for d in rows)
    for p in read_pcap(pcap, "ctu-session-audit", max_packets=5000000):
        counts["total_observations"] += 1
        if counts["total_observations"] % 100000 == 0:
            print(json.dumps({"phase":"counter_verification","packets":counts["total_observations"]}), flush=True)
        quality.update(p.quality)
        if previous is not None and p.time_ns < previous:
            counts["timestamp_regressions"] += 1
        previous = p.time_ns
        matches = candidates(p, index)
        status = (
            "unmatched"
            if not matches
            else (
                "ambiguous"
                if len(matches) > 1
                else (
                    "unique_missing_duration"
                    if matches[0]["end"] is None
                    else "unique_interval"
                )
            )
        )
        counts[status] += 1
        if len(samples[status]) < 4:
            samples[status].append(
                {
                    "packet_id": p.event_id,
                    "timestamp_ns": p.time_ns,
                    "source_connection_uids": [d["uid"] for d in matches[:4]],
                    "quality": list(p.quality),
                }
            )
        if status == "unique_interval" and p.l3_bytes is not None:
            d = matches[0]
            direction = (
                0
                if (p.source, p.source_port) == (d["id.orig_h"], int(d["id.orig_p"]))
                else 2
            )
            d["observed"][direction] += 1
            d["observed"][direction + 1] += p.l3_bytes
            d["first_observed"] = (
                p.time_ns
                if d["first_observed"] is None
                else min(d["first_observed"], p.time_ns)
            )
    good = {d["i"] for d in rows if verified(d) and uid_counts[d["uid"]] == 1}
    memberships = Counter()
    window_members = defaultdict(Counter)
    flow = FlowEngine()
    windows = WindowEngine("ctu-session-audit")
    exported = []
    native_packet_membership = defaultdict(Counter)
    summaries = []
    with (private / "packet_membership.jsonl").open("w", encoding="utf-8") as out:
        for p in read_pcap(pcap, "ctu-session-audit", max_packets=5000000):
            matches = candidates(p, index)
            label = "unknown"
            if len(matches) == 1 and matches[0]["i"] in good:
                label = {
                    "Benign": "verified_benign",
                    "Malicious": "verified_malicious",
                    "Background": "background",
                }.get(matches[0]["label"], "unknown")
            memberships[label] += 1
            if sum(memberships.values()) % 100000 == 0:
                print(json.dumps({"phase":"native_extraction","packets":sum(memberships.values())}), flush=True)
            if p.source and p.destination and p.l3_bytes is not None:
                window_members[p.time_ns // 10**9][label] += 1
            out.write(
                json.dumps(
                    {
                        "packet_id": p.event_id,
                        "time_ns": p.time_ns,
                        "connection_uids": [d["uid"] for d in matches],
                        "membership": label,
                        "protocol": p.protocol,
                        "ip_bytes": p.l3_bytes,
                    }
                )
                + "\n"
            )
            prior_late = flow.counters["late_packets"]
            output = flow.observe(p)
            if p.flow_eligible and flow.counters["late_packets"] == prior_late:
                active = flow.flows.get(flow._key(p))
                fid = (
                    active.id
                    if active
                    else next(
                        (
                            f["flow_id"]
                            for f in output
                            if f["termination"] == "tcp_rst"
                            and f["last_ns"] == p.time_ns
                            and key(
                                f["protocol"],
                                f["source"],
                                f["source_port"],
                                f["destination"],
                                f["destination_port"],
                            )
                            == flow._key(p)
                        ),
                        None,
                    )
                )
                if fid is not None:
                    owner = (
                        matches[0]["i"]
                        if len(matches) == 1 and matches[0]["i"] in good
                        else "unknown"
                    )
                    native_packet_membership[fid][owner] += 1
            exported.extend(output)
            summaries.extend(windows.observe(p))
    exported.extend(flow.finish())
    summaries.extend(windows.finish())
    native = Counter()
    native_candidates = []
    for f in exported:
        try:
            native_transform(f)
        except ValueError as e:
            native["excluded: " + str(e)] += 1
            continue
        native["feature_eligible"] += 1
        k = key(
            f["protocol"],
            f["source"],
            f["source_port"],
            f["destination"],
            f["destination_port"],
        )
        matches = []
        for d in index.get(k, []):
            if d["i"] not in good:
                continue
            forward = (f["source"], f["source_port"]) == (
                d["id.orig_h"],
                int(d["id.orig_p"]),
            )
            observed = [
                f["forward_packets"],
                f["forward_l3_bytes"],
                f["backward_packets"],
                f["backward_l3_bytes"],
            ]
            expected = (
                d["observed"] if forward else d["observed"][2:] + d["observed"][:2]
            )
            if (
                observed == expected
                and native_packet_membership[f["flow_id"]]
                == Counter({d["i"]: f["forward_packets"] + f["backward_packets"]})
                and abs(f["first_ns"] - d["start"]) <= TOLERANCE_NS
                and abs(f["last_ns"] - d["end"]) <= TOLERANCE_NS
            ):
                matches.append(d)
        if len(matches) == 1:
            native_candidates.append((f, matches[0]))
        else:
            native["no_unique_whole_connection_correspondence"] += 1
    use_counts = Counter(d["i"] for f, d in native_candidates)
    labeled_native = []
    for f, d in native_candidates:
        if use_counts[d["i"]] != 1:
            native["reused_connection_mapping_excluded"] += 1
        else:
            native["whole_connection_" + d["label"]] += 1
            if d["label"] in ("Benign", "Malicious"):
                labeled_native.append(
                    dict(
                        id=f["flow_id"],
                        connection_uid=d["uid"],
                        first_ns=f["first_ns"],
                        last_ns=f["last_ns"],
                        family=d["detailedlabel"],
                        y=int(d["label"] == "Malicious"),
                        x=native_transform(f),
                    )
                )
    with (private / "native16_labeled.jsonl").open("w", encoding="utf-8") as out:
        for row in sorted(labeled_native, key=lambda r: (r["last_ns"], r["id"])):
            out.write(json.dumps(row) + "\n")
    wc = Counter()
    with (private / "window_membership.jsonl").open("w", encoding="utf-8") as out:
        for w in summaries:
            m = window_members[w["start_ns"] // 10**9]
            # Any unknown contribution prevents a verified binary window label.
            unknown = m["unknown"] + m["background"]
            b = m["verified_benign"]
            a = m["verified_malicious"]
            status = (
                "unknown"
                if unknown
                else (
                    "mixed"
                    if a and b
                    else (
                        "verified_malicious_activity"
                        if a
                        else "verified_benign_activity" if b else "unknown"
                    )
                )
            )
            wc[status] += 1
            try:
                window_transform(w)
                wc["feature_eligible_" + status] += 1
            except ValueError:
                wc["feature_ineligible"] += 1
            out.write(
                json.dumps(
                    {
                        "window_id": w["window_id"],
                        "counts": dict(m),
                        "status": status,
                        "packet_accounting_matches": sum(m.values())
                        == w["packet_count"],
                    }
                )
                + "\n"
            )
    (private / "connection_audit.json").write_text(
        json.dumps(rows, indent=2), encoding="utf-8"
    )
    result = {
        "clock_alignment": {
            "first_unique_interval_matches": len(
                [d for d in rows if d["first_observed"] is not None]
            ),
            "first_match_minus_source_start_median_ns": statistics.median(
                [
                    d["first_observed"] - d["start"]
                    for d in rows
                    if d["first_observed"] is not None
                ]
            ),
            "first_match_exactly_at_source_start": sum(
                d["first_observed"] == d["start"] for d in rows
            ),
            "timestamp_regressions": counts["timestamp_regressions"],
            "clock_adjustment_applied_ns": 0,
            "limits": "Matching is not proof of common clock correctness. No offset fitted to labels; duration tails and reused tuples stay excluded.",
        },
        "flow_engine_counters": dict(flow.counters),
        "window_engine_counters": dict(windows.counters),
        "counter_unverified_connection_reasons": dict(
            Counter(
                (
                    "missing_duration"
                    if d["end"] is None
                    else (
                        "source_missed_bytes"
                        if d["missed_bytes"] != "0"
                        else "accounting_or_first_timestamp_mismatch"
                    )
                )
                for d in rows
                if d["i"] not in good
            )
        ),
        "source_frame_repeat_audit": adjacent_frame_repeats(
            pcap, private / "packet_membership.jsonl"
        ),
        "inspected_connection_examples": {
            kind: [
                {
                    k: d[k]
                    for k in (
                        "uid",
                        "ts",
                        "duration",
                        "label",
                        "detailedlabel",
                        "observed",
                        "orig_pkts",
                        "orig_ip_bytes",
                        "resp_pkts",
                        "resp_ip_bytes",
                        "history",
                    )
                }
                for d in [r for r in rows if predicate(r)][:3]
            ]
            for kind, predicate in {
                "counter_verified": lambda d: d["i"] in good,
                "duration_present_but_counter_not_verified": lambda d: d["end"]
                is not None
                and d["i"] not in good,
                "missing_duration": lambda d: d["end"] is None,
            }.items()
        },
        "source_session": source_session
        or "Echo / 2023-02-26; smallest local daily PCAP chosen by bytes before label inspection",
        "publisher": "https://zenodo.org/records/7958259",
        "license": "CC-BY-4.0",
        "files": {
            n: {"name": p.name, "sha256": digest(p)}
            for n, p in [
                ("pcap", pcap),
                ("connections", conn),
                ("label_config", labels),
            ]
        },
        "implementation_sha256": digest(__file__),
        "matching_rules": {
            "bidirectional_tuple": True,
            "interval_tolerance_ns": TOLERANCE_NS,
            "missing_duration": "unknown ownership until next same-tuple start; blocks confident matches",
            "verification": "unique interval, first timestamp, exact directional packet/IP-byte totals, zero missed bytes, unique UID",
            "retransmissions": "counted as observed; no invented deduplication",
            "endpoint_identifiers": "membership only, never ML features",
        },
        "packet_mapping": dict(counts),
        "verified_membership": dict(memberships),
        "connection_rows": len(rows),
        "connection_labels": dict(Counter(d["label"] for d in rows)),
        "counter_verified_connections": dict(
            Counter(d["label"] for d in rows if d["i"] in good)
        ),
        "reused_tuple_groups": sum(len(v) > 1 for v in index.values()),
        "source_exclusions": dict(excluded),
        "quality_observations": dict(quality),
        "manual_inspection_samples": dict(samples),
        "native16": dict(native),
        "native_exported_segments": len(exported),
        "window12": dict(wc),
        "window_summaries": len(summaries),
        "native_schema_sha256": native_contract()["schema_sha256"],
        "extraction_configuration": {
            "flow_cap": 1024,
            "idle_s": 30,
            "active_s": 120,
            "reorder_s": 2,
            "fin_grace_s": 2,
            "window_seconds": 1,
            "window_lateness_s": 2,
        },
        "extractor_implementation_hashes": {
            name: digest(
                Path(__file__).resolve().parents[1] / "src/autoshield/network" / name
            )
            for name in ("packets.py", "flows.py", "native.py", "windows.py")
        },
        "native_membership_rule": "Every actually aggregated packet must map to the same counter-verified source connection; exact directional counts and whole boundaries; one segment per connection. Split/merged/unknown memberships rejected.",
        "window_schema_sha256": window_contract()["schema_sha256"],
        "training_permitted": False,
        "partition_decision": "Mapping/extraction verification only: exactly one capture session; no independent-session fit/selection/calibration/evaluation protocol established",
        "label_limits": "Source expert connection assertions; exact counters do not independently prove packet malicious intent. Mixed windows not silently binary; unknown/background excluded. No classifier fit or protected scoring.",
        "wall_s": time.perf_counter() - started,
    }
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("pcap", "conn", "labels", "private", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--session")
    p.add_argument("--max-source-mib", type=int, default=100)
    a = p.parse_args()
    result = run(a.pcap, a.conn, a.labels, a.private, a.session, a.max_source_mib)
    a.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
