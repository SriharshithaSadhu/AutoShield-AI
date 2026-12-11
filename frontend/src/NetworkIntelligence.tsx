import { useEffect, useRef, useState } from "react";
import { Button } from "./components/ui/button";

type Row = Record<string, unknown>;
function CoverageView({ row }: { row: Row }) {
  const features = row.feature_computability as Record<
    string,
    { numerator: number; denominator: number; unit: string }
  >;
  const sources = row.sensors as Row[];
  return (
    <div>
      <h4>Observation coverage, not measured security coverage</h4>
      <p>
        Actual ML inference attempts: {String(row.actual_ml_inference_attempts)}
        . Qualified live models: {String(row.qualified_live_models)}. Feature
        availability does not establish attack recall.
      </p>
      <table>
        <thead>
          <tr>
            <th>Resolution</th>
            <th>Retained observations</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(
            row.retained_observations_by_resolution as Record<string, number>,
          ).map(([name, count]) => (
            <tr key={name}>
              <td>{name}</td>
              <td>{count}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p>
        {Object.entries(features)
          .map(
            ([name, value]) =>
              `${name}: ${value.numerator}/${value.denominator} ${value.unit} feature-computable`,
          )
          .join(" · ")}
      </p>
      {sources.map((source) => (
        <article key={String(source.sensor_id)}>
          <strong>
            {String(source.name)} · {String(source.state)}
          </strong>
          <p>
            {(source.degradation_reasons as string[]).join(" · ") ||
              "No reported operational degradation; security qualification still unavailable."}
          </p>
          <p>
            Flow capacity: {String(source.flow_state_capacity ?? "unknown")};
            peak observed occupancy:{" "}
            {String(source.peak_flow_occupancy ?? "unknown")}. Delivery losses:{" "}
            {String(source.queue_dropped ?? "unknown")}; window losses:{" "}
            {String(source.window_queue_dropped ?? "unknown")}; kernel capture
            drops: {String(source.kernel_capture_drops ?? "unknown")}.
          </p>
        </article>
      ))}
      <details>
        <summary>Coverage and exclusion evidence</summary>
        <pre style={{ whiteSpace: "pre-wrap" }}>
          {JSON.stringify(row, null, 2)}
        </pre>
      </details>
    </div>
  );
}
type Summary = {
  retained_observation_counts: Record<string, number>;
  protocol_observation_counts: Record<string, number>;
  assets_retained: number;
  detections_retained: number;
  incidents_retained: number;
  receipts_per_second_last_60s: number;
};
export default function NetworkIntelligence({
  request,
}: {
  request: <T>(path: string, body?: unknown) => Promise<T>;
}) {
  const requestRef = useRef(request);
  requestRef.current = request;
  const [mode, setMode] = useState("live");
  const [view, setView] = useState("Observations");
  const [summary, setSummary] = useState<Summary>();
  const [rows, setRows] = useState<Row[]>([]);
  const [rowsContext, setRowsContext] = useState("");
  const [capabilities, setCapabilities] = useState<Row>();
  const [sensors, setSensors] = useState<Row[]>([]);
  const [detail, setDetail] = useState<unknown>();
  const [error, setError] = useState("");
  const [captureInterface, setCaptureInterface] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [enrolled, setEnrolled] = useState<{
    id: string;
    sensor_token: string;
  }>();
  const capture = capabilities?.capture as
    { binary_available?: boolean; interfaces?: string[] } | undefined;
  async function enrollPacketSource() {
    try {
      setEnrolled(
        await request("network-sensors", {
          name: "Authorized packet sensor",
          interface: captureInterface,
          provider: "tshark_fields_v1",
          mode: "live",
          authorized_source: true,
        }),
      );
      setError("");
    } catch (e) {
      setError(String(e));
    }
  }
  useEffect(() => {
    let current = true;
    let inFlight = false;
    setRows([]);
    setDetail(undefined);
    setSummary(undefined);
    async function refresh() {
      if (inFlight) return;
      inFlight = true;
      const request = requestRef.current;
      try {
        const query = `?mode=${mode}`;
        const [s, c, result, sensorRows] = await Promise.all([
          request<Summary>("network/summary" + query),
          request<Row>("network/capabilities"),
          request<unknown>(
            "network/" +
              ({
                Observations: "observations",
                Detections: "detections",
                Assets: "assets",
                Incidents: "incidents",
                "Feature compatibility": "feature-compatibility",
                "Native profile": "native-profile",
                "Window profile": "window-profile",
                "Native data": "native-mapping-status",
                Coverage: "coverage",
                "System health": "capabilities",
              }[view] ?? "observations") +
              query,
          ),
          request<Row[]>("sensors"),
        ]);
        if (!current) return;
        setSummary(s);
        setCapabilities(c);
        setError("");
        setSensors(
          sensorRows.filter((row) => (row.source_mode ?? "live") === mode),
        );
        setRows(Array.isArray(result) ? result : [result as Row]);
        setRowsContext(`${mode}/${view}`);
      } catch (e) {
        if (current) setError(String(e));
      } finally {
        inFlight = false;
      }
    }
    void refresh();
    const timer = setInterval(() => void refresh(), 5000);
    function networkChanged(event: Event) {
      if (
        (event as CustomEvent<{ modes: string[] }>).detail?.modes?.includes(
          mode,
        )
      )
        void refresh();
    }
    window.addEventListener("autoshield-network-change", networkChanged);
    return () => {
      current = false;
      clearInterval(timer);
      window.removeEventListener("autoshield-network-change", networkChanged);
    };
  }, [mode, view]);
  return (
    <section className="panel">
      <h2>Network intelligence</h2>
      <details>
        <summary>First-run packet sensor setup</summary>
        <p>
          {capture?.binary_available
            ? "TShark is installed. Select only an interface you control; enrollment does not start capture."
            : "TShark is unavailable. Install the official TShark package and required capture driver/permissions, then refresh. No installer or driver runs from this page."}
        </p>
        <label>
          Authorized capture interface{" "}
          <select
            aria-label="Authorized capture interface"
            value={captureInterface}
            onChange={(e) => {
              setCaptureInterface(e.target.value);
              setAuthorized(false);
            }}
          >
            <option value="">Select explicitly</option>
            {(capture?.interfaces ?? []).map((line) => (
              <option
                key={line}
                value={line.replace(/^\d+\.\s*/, "").split(" (")[0]}
              >
                {line}
              </option>
            ))}
          </select>
        </label>
        <label>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />{" "}
          I authorize packet metadata collection on the selected interface
        </label>
        <Button
          disabled={
            !capture?.binary_available || !captureInterface || !authorized
          }
          onClick={() => void enrollPacketSource()}
        >
          Enroll selected packet sensor
        </Button>
        <p>
          A normal Wi-Fi adapter is not a network-wide sensor. Limit controlled
          tests with explicit capture ports and exclude telemetry transport to
          avoid observing the sensor's own delivery traffic.
        </p>
        {enrolled && (
          <div>
            <p>
              Sensor ID: {enrolled.id}. Credential is shown once; store
              privately as AUTOSHIELD_SENSOR_TOKEN.
            </p>
            <input
              type="password"
              readOnly
              aria-label="One-time packet sensor credential"
              value={enrolled.sensor_token}
            />
            <p>
              Run the packet agent locally after setting the private credential.
              Enrollment never runs remote commands.
            </p>
            <code>
              python -m autoshield.packet_agent --server SERVER_ORIGIN
              --sensor-id {enrolled.id} --interface &quot;{captureInterface}
              &quot; --seconds 10 --authorize-capture --capture-port
              AUTHORIZED_TEST_PORT
            </code>
          </div>
        )}
      </details>
      <p>
        Observed metadata and explainable findings. No qualified live ML model,
        verified attack labels, or network safety verdict.
      </p>
      <label>
        Telemetry provenance{" "}
        <select
          aria-label="Telemetry provenance"
          value={mode}
          onChange={(e) => setMode(e.target.value)}
        >
          <option value="live">Live observations</option>
          <option value="offline_pcap">Offline PCAP</option>
          <option value="reference_fixture">
            Reference fixtures (not live traffic)
          </option>
        </select>
      </label>
      <p>
        Current source: <strong>{mode}</strong>. Packet capture prerequisites
        and actual availability appear under System health. Kernel packet drops
        remain unknown when unmeasured.
      </p>
      <div className="actions">
        {[
          "Observations",
          "Detections",
          "Assets",
          "Incidents",
          "Feature compatibility",
          "Native profile",
          "Window profile",
          "Native data",
          "Coverage",
          "System health",
        ].map((v) => (
          <Button key={v} onClick={() => setView(v)} aria-pressed={view === v}>
            {v}
          </Button>
        ))}
      </div>
      {error && <p role="alert">{error}</p>}
      {summary && (
        <p>
          {Object.entries(summary.retained_observation_counts)
            .map(([k, v]) => `${k}: ${v}`)
            .join(" · ") || "No retained observations in this mode"}
          . Observed endpoints: {summary.assets_retained}; findings:{" "}
          {summary.detections_retained}; incidents: {summary.incidents_retained}
          . Server receipts/s (60s):{" "}
          {summary.receipts_per_second_last_60s.toFixed(2)}.
        </p>
      )}
      {view === "Assets" && (
        <p>
          Passive endpoint and relationship observations; ports do not prove
          application identity, OS, ownership, or device type.
        </p>
      )}
      {view === "Detections" && (
        <p>
          Behavior rules are experimental heuristics. Signature matches carry
          external rule priority, not a calibrated attack probability.
        </p>
      )}
      {view === "Incidents" && (
        <p>
          Automatically grouped evidence is unconfirmed. Informational
          observations and operational warnings are preserved; analyst
          confirmation requires a recorded review.
        </p>
      )}
      <h3>{view}</h3>
      {view === "System health" && (
        <pre style={{ whiteSpace: "pre-wrap" }}>
          {JSON.stringify({ capabilities, sensors }, null, 2)}
        </pre>
      )}
      {view !== "System health" &&
        rowsContext === `${mode}/${view}` &&
        rows.map((row, i) => (
          <article key={String(row.id ?? i)} className="panel">
            {view === "Coverage" && <CoverageView row={row} />}
            {view === "Detections" && (
              <div>
                <h4>
                  {String(row.category ?? "Detection").replaceAll("_", " ")}
                </h4>
                <p>
                  {String(
                    (row.evidence as Row)?.explanation ??
                      "Inspect the supporting evidence before verification.",
                  )}
                </p>
                <p>
                  Observed source: {String(row.source ?? "unknown")} · Provider:{" "}
                  {String(row.provider ?? "unknown")} ·{" "}
                  {String(
                    (row.evidence as Row)?.qualification ?? "unqualified",
                  )}{" "}
                  · Verification:{" "}
                  {String(
                    (row.evidence as Row)?.verification_status ?? "unverified",
                  )}
                </p>
              </div>
            )}
            {view === "Incidents" && (
              <Button
                onClick={() => {
                  void request(`network/incidents/${row.id}`)
                    .then(setDetail)
                    .catch((e) => setError(String(e)));
                }}
              >
                Inspect supporting evidence
              </Button>
            )}
            {view === "Coverage" ? null : view === "Observations" ||
              view === "Detections" ? (
              <details>
                <summary>
                  {String(
                    row.telemetry_type ?? "Supporting detection evidence",
                  )}{" "}
                  · {String(row.source ?? "unknown source")} →{" "}
                  {String(row.destination ?? "unknown destination")}
                </summary>
                <pre
                  style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
                >
                  {JSON.stringify(row, null, 2)}
                </pre>
              </details>
            ) : (
              <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                {JSON.stringify(row, null, 2)}
              </pre>
            )}
          </article>
        ))}
      {rows.length === 0 && !error && (
        <p>No records for this provenance mode.</p>
      )}
      {detail !== undefined && (
        <aside>
          <h3>Incident evidence</h3>
          <p>
            Missing retained evidence is explicitly listed. Human review is an
            operator assertion and never an automatic training label.
          </p>
          <pre style={{ whiteSpace: "pre-wrap" }}>
            {JSON.stringify(detail, null, 2)}
          </pre>
        </aside>
      )}
    </section>
  );
}
