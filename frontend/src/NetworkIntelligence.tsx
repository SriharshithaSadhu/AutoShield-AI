import { useEffect, useRef, useState } from "react";
import { Button } from "./components/ui/button";

type Row = Record<string, unknown>;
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
  const [capabilities, setCapabilities] = useState<Row>();
  const [sensors, setSensors] = useState<Row[]>([]);
  const [detail, setDetail] = useState<unknown>();
  const [error, setError] = useState("");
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
      } catch (e) {
        if (current) setError(String(e));
      } finally {
        inFlight = false;
      }
    }
    void refresh();
    const timer = setInterval(() => void refresh(), 5000);
    return () => {
      current = false;
      clearInterval(timer);
    };
  }, [mode, view]);
  return (
    <section className="panel">
      <h2>Network intelligence</h2>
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
      <h3>{view}</h3>
      {view === "System health" && (
        <pre style={{ whiteSpace: "pre-wrap" }}>
          {JSON.stringify({ capabilities, sensors }, null, 2)}
        </pre>
      )}
      {view !== "System health" &&
        rows.map((row, i) => (
          <article key={String(row.id ?? i)} className="panel">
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
            <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {JSON.stringify(row, null, 2)}
            </pre>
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
