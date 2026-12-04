# Sensor-to-model compatibility audit

| Property | Current live adapter | Historical NF model input | Historical corrected-CSE input |
|---|---|---|---|
| Observation unit | OS socket state at poll time | Completed bidirectional exported flow | Completed corrected exporter row |
| Time | UTC poll-start observation | Idealized flow-end milliseconds proxy | Start timestamp + raw microsecond duration |
| Direction | Local / remote socket; not initiator | IN/OUT fields from published exporter | Fwd/Bwd fields from correction pipeline |
| Duration | Unavailable | `FLOW_DURATION_MILLISECONDS` | `Flow Duration` in microseconds |
| Packets | Unavailable | `IN_PKTS`, `OUT_PKTS` | `Total Fwd Packet`, `Total Bwd packets` |
| Bytes | Unavailable | `IN_BYTES`, `OUT_BYTES` | `Total Length of Fwd Packet`, `Total Length of Bwd Packet` |
| Additional required inputs | None available for ML | Retransmitted packet counts, shortest/longest packet size, TCP flag aggregate, integer protocol | Integer protocol |
| Termination / timeout | Snapshot polling; no reconstructed flow termination | Historical exporter rules; not verified against a new live exporter | Historical correction/exporter rules; not verified against a new live exporter |
| Missing values | Null remote endpoint retained; no invented counters | Existing transformation/validation semantics | Six observed integer fields; no scaling or invented values |
| Live model status | Telemetry-only | Unsupported features; no live qualification | Unsupported features; no live qualification |

The NF source cache contains 46 named fields; only the eleven raw required fields feed the fixed physical14 derivation. Field names are resolved explicitly and uniqueness/width checked. CSE uses the six original integer columns, with no NF conversion. Endpoints are telemetry metadata, not model predictors.

Historical raw/cache identity and reconstruction checks establish preservation of those exporter values. They do **not** prove that another exporter uses the same packet-length layer, retransmission algorithm, originator choice, timeout or termination behavior. Exact byte accounting and collector-delay equivalence remain unresolved without matching packet evidence. This uncertainty is not filled by guessing units or setting missing fields to zero.

`platform/compatibility.py` reports unsupported fields, incompatible observation units, unverified definitions or structural schema compatibility. `GET /api/sensors/{id}/compatibility/{version}` evaluates the actual registered model schema. No current result permits live inference. Even an engineering contract with matching names/units/profile is only structurally compatible; independent extraction verification and qualification are additional gates.

## Required next validation

Use an isolated authorized lab and a precisely versioned exporter. Preserve reference PCAPs privately, independently calculate packet direction/count/byte/size/flag and duration values, test TCP/UDP closure and active/inactive timeout cases, measure dropped traffic and export delay, and compare every model input with the reference observations. Keep observation availability causal. Freeze the adapter before evaluation; do not tune it to attack labels. No such packet-equivalence result is claimed in this milestone.
