import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield,
  Activity,
  FlaskConical,
  Layers,
  ClipboardCheck,
  BookOpen,
  ScrollText,
  Radio,
  AlertTriangle,
  LogOut,
  Play,
  RefreshCw,
} from "lucide-react";
import * as echarts from "echarts/core";
import { BarChart } from "echarts/charts";
import {
  GridComponent,
  TooltipComponent,
  LegendComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { Button } from "./components/ui/button";
import SearchLab from "./SearchLab";
import RegistryPanel from "./RegistryPanel";
import LiveSensors from "./LiveSensors";
import NetworkIntelligence from "./NetworkIntelligence";
import "./style.css";
echarts.use([
  BarChart,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  CanvasRenderer,
]);
type Overview = {
  mode: string;
  flows: number;
  alerts: number;
  reviewed: number;
  deployment_state: string;
  sensor_state: string;
  warning: string;
  resources?: { rss_bytes: number; process_cpu_seconds: number; scope: string };
  runs: Run[];
};
type Run = {
  id: string;
  model: string;
  state: string;
  processed: number;
  alerts: number;
  timings: {
    inference_batch_p95_ms?: number;
    persistence_batch_p95_ms?: number;
    scope?: string;
  };
  error?: string;
};
type Observation = {
  id: number;
  run_id: string;
  ordinal: number;
  arrival_ms: number;
  source: string;
  destination: string;
  port: number;
  protocol: number;
  score: number;
  alert: boolean;
  model: string;
};
type Model = {
  id: string;
  method: string;
  status: string;
  metrics: {
    recall: number;
    fpr: number;
    worst_window_fpr: number;
  };
  model_bytes: number;
  deployment_eligible: boolean;
  rejection_reasons: string[];
  evidence_file: string;
  evidence_sha256: string;
  evidence_scope: string;
  window_label: string;
};
type Audit = {
  id: number;
  created: string;
  kind: string;
  detail: Record<string, unknown>;
};
type Literature = {
  id: string;
  title: string;
  doi: string;
  verification: string;
  source: string;
  limitations: string;
  reuse: string;
};
const pages = [
  ["Overview", Activity],
  ["Network replay", Radio],
  ["Live sensors", Radio],
  ["Network intelligence", Activity],
  ["Alerts & review", ClipboardCheck],
  ["Model registry", Layers],
  ["AutoML laboratory", FlaskConical],
  ["Research evidence", BookOpen],
  ["Capabilities", FlaskConical],
  ["Audit trail", ScrollText],
] as const;
const pct = (x: number) => `${(x * 100).toFixed(x > 0 && x < 0.01 ? 4 : 2)}%`;
function EvidenceChart({ models }: { models: Model[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!ref.current) return;
    const c = echarts.init(ref.current, "dark");
    c.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      legend: { top: 0, textStyle: { color: "#b6c3d9" } },
      grid: { left: 55, right: 30, top: 55, bottom: 35 },
      xAxis: { type: "category", data: models.map((m) => m.method) },
      yAxis: { type: "value", name: "Percent", max: 100 },
      series: [
        {
          name: "Attack recall",
          type: "bar",
          data: models.map((m) => +(m.metrics.recall * 100).toFixed(2)),
          itemStyle: { color: "#38d9b5" },
          barMaxWidth: 52,
        },
        {
          name: "False-positive rate",
          type: "bar",
          data: models.map((m) => +(m.metrics.fpr * 100).toFixed(2)),
          itemStyle: { color: "#f1b66a" },
          barMaxWidth: 52,
        },
      ],
    });
    const r = () => c.resize();
    window.addEventListener("resize", r);
    return () => {
      window.removeEventListener("resize", r);
      c.dispose();
    };
  }, [models]);
  return (
    <div
      ref={ref}
      className="chart"
      role="img"
      aria-label="Historical development recall and false-positive rates"
    />
  );
}
function App() {
  const [draft, setDraft] = useState("");
  const [token, setToken] = useState("");
  const [page, setPage] = useState("Overview");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [models, setModels] = useState<Model[]>([]);
  const [flows, setFlows] = useState<Observation[]>([]);
  const [alarms, setAlarms] = useState<Observation[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [literature, setLiterature] = useState<Literature[]>([]);
  const [cap, setCap] = useState<Record<string, unknown>>({});
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [model, setModel] = useState("flow");
  const [count, setCount] = useState(2000);
  const [filter, setFilter] = useState("");
  const [connected, setConnected] = useState(false);
  const [selected, setSelected] = useState<Observation | null>(null);
  const [label, setLabel] = useState("1");
  const [reviewer, setReviewer] = useState("");
  const [evidence, setEvidence] = useState("");
  const refreshing = useRef(false);
  const sessionEpoch = useRef(0);
  function lockConsole() {
    sessionEpoch.current += 1;
    setToken("");
    setOverview(null);
    setFlows([]);
    setAlarms([]);
    setModels([]);
    setAudit([]);
    setLiterature([]);
    setCap({});
    setSelected(null);
    setError("");
    setNotice("");
    setPage("Overview");
  }
  async function api<T>(path: string, body?: unknown): Promise<T> {
    const r = await fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const d = await r.json();
    if (!r.ok)
      throw new Error(
        typeof d.detail === "string"
          ? d.detail
          : Array.isArray(d.detail?.reasons)
            ? d.detail.reasons.join(" ")
            : Array.isArray(d.detail)
              ? d.detail
                  .map(
                    (e: { loc?: string[]; msg?: string }) =>
                      `${e.loc?.join(".") ?? "Input"}: ${e.msg ?? "invalid"}`,
                  )
                  .join("; ")
              : "Request could not be completed.",
      );
    return d;
  }
  async function refresh() {
    if (refreshing.current) return;
    refreshing.current = true;
    const epoch = sessionEpoch.current;
    try {
      const [o, m, f, a, c, r, af] = await Promise.all([
        api<Overview>("overview"),
        api<Model[]>("models"),
        api<Observation[]>("observations?limit=100"),
        api<Audit[]>("audit"),
        api<Record<string, unknown>>("capabilities"),
        api<{ literature: Literature[] }>("research"),
        api<Observation[]>("observations?alerts_only=true&limit=100"),
      ]);
      if (epoch !== sessionEpoch.current) return;
      setOverview(o);
      setModels(m);
      setFlows(f);
      setAlarms(af);
      setAudit(a);
      setCap(c);
      setLiterature(r.literature);
      setError("");
    } catch (e) {
      if (epoch === sessionEpoch.current) setError(String(e));
    } finally {
      refreshing.current = false;
    }
  }
  useEffect(() => {
    if (!token) return;
    let active = true;
    void refresh();
    const ws = new WebSocket(
      `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/events`,
    );
    ws.onopen = () => ws.send(JSON.stringify({ token }));
    ws.onmessage = (e) => {
      if (!active) return;
      const v = JSON.parse(e.data);
      if (v.type === "network_changed")
        window.dispatchEvent(
          new CustomEvent("autoshield-network-change", {
            detail: { modes: v.modes },
          }),
        );
      if (v.type === "overview") {
        setOverview(v.data);
        setConnected(true);
      }
    };
    ws.onclose = () => setConnected(false);
    const timer = setInterval(() => void refresh(), 5000);
    return () => {
      active = false;
      clearInterval(timer);
      ws.close();
      setConnected(false);
    };
  }, [token]);
  async function replay() {
    setBusy(true);
    setError("");
    try {
      await api("replays", { model, max_rows: count });
      setNotice(
        "Replay submitted. Counts represent model predictions, not verified incidents.",
      );
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function review() {
    if (!selected) return;
    setBusy(true);
    try {
      await api("feedback", {
        observation_id: selected.id,
        label: Number(label),
        reviewer,
        evidence,
      });
      setSelected(null);
      setNotice(
        "Review saved with provenance. A reviewed subset is not an unbiased performance estimate.",
      );
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  if (!token)
    return (
      <main className="login">
        <section className="login-card">
          <Shield size={38} className="brand-icon" />
          <span className="eyebrow">RESEARCH OPERATIONS CONSOLE</span>
          <h1>
            AutoShield<span> AI</span>
          </h1>
          <p>
            Network detection. Measured evidence.
            <br />
            Accountable model decisions.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setToken(draft);
              setDraft("");
            }}
          >
            <label htmlFor="token">Local operator access token</label>
            <input
              id="token"
              autoComplete="off"
              type="password"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              minLength={16}
              required
            />
            <Button className="w-full mt-4" type="submit">
              Open console
            </Button>
          </form>
          <p className="muted small">
            Token stays in memory. This prototype uses historical replay; no
            live network sensor is connected.
          </p>
        </section>
      </main>
    );
  const displayed = (page === "Alerts & review" ? alarms : flows).filter((f) =>
    `${f.source} ${f.destination} ${f.port} ${f.model}`.includes(filter),
  );
  return (
    <div className="shell">
      <aside>
        <div className="brand">
          <Shield />
          <strong>
            AutoShield <span>AI</span>
          </strong>
        </div>
        <div className="workspace">
          ENGINEERING WORKSPACE<span>Local research environment</span>
        </div>
        <nav aria-label="Main navigation">
          {pages.map(([name, Icon]) => (
            <button
              key={name}
              className={page === name ? "active" : ""}
              onClick={() => setPage(name)}
            >
              <Icon size={19} />
              {name}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="mode-pill">
            {page === "Network intelligence"
              ? "SOURCE-SCOPED TELEMETRY"
              : page === "Live sensors"
                ? "LIVE TELEMETRY"
                : page === "AutoML laboratory"
                  ? "RESEARCH"
                  : "HISTORICAL REPLAY"}
          </span>
          <p>
            Experimental detectors
            <br />
            Deployment not qualified
          </p>
          <button onClick={lockConsole}>
            <LogOut size={16} />
            Lock console
          </button>
        </div>
      </aside>
      <div className="content">
        <header>
          <div>
            <span className="eyebrow">AUTOSHIELD / {page.toUpperCase()}</span>
            <h1>{page}</h1>
          </div>
          <div className="header-actions">
            <span className="connection">
              {connected
                ? "Event stream connected"
                : "Event stream disconnected"}
            </span>
            <Button variant="outline" onClick={() => void refresh()}>
              <RefreshCw size={16} />
              Refresh
            </Button>
            <Button
              variant="outline"
              aria-label="Lock operator session"
              onClick={lockConsole}
            >
              <LogOut size={16} />
            </Button>
          </div>
        </header>
        <div className="warning">
          <AlertTriangle size={20} />
          <div>
            <strong>No qualified live detector</strong>
            <p>
              {page === "Network intelligence"
                ? "Source-scoped metadata and experimental findings · historical ML inference remains blocked."
                : page === "Live sensors"
                  ? "Live socket metadata only · no compatible qualified inference or verified live accuracy."
                  : "Historical replay / research predictions · no verified real-time accuracy, recall or FPR."}
            </p>
          </div>
        </div>
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="notice">
            {notice}
          </div>
        )}
        {page === "Overview" && (
          <>
            <div className="stats">
              {[
                [
                  "Replayed flows",
                  overview?.flows.toLocaleString() ?? "—",
                  "Persisted observations",
                ],
                [
                  "Model alarms",
                  overview?.alerts.toLocaleString() ?? "—",
                  "Unverified suspicious events",
                ],
                [
                  "Reviewed flows",
                  overview?.reviewed.toLocaleString() ?? "—",
                  "Operator-supplied feedback",
                ],
                ["Live sensor", "Not connected", "No live deployment claim"],
              ].map(([a, b, c]) => (
                <section className="stat" key={a}>
                  <span>{a}</span>
                  <strong>{b}</strong>
                  <small>{c}</small>
                </section>
              ))}
            </div>
            {overview?.resources && (
              <p className="muted">
                Backend process:{" "}
                {(overview.resources.rss_bytes / 1048576).toFixed(1)} MiB
                resident memory ·{" "}
                {overview.resources.process_cpu_seconds.toFixed(2)} CPU seconds
                accumulated. Desktop process measurement; not Raspberry Pi or
                whole-system usage.
              </p>
            )}
            <div className="two-col">
              <section className="panel">
                <div className="panel-title">
                  <div>
                    <h2>Detection evidence</h2>
                    <p>Historical NF-ToN-IoT-v3 development results</p>
                  </div>
                  <span className="tag">9.16M FLOWS</span>
                </div>
                <EvidenceChart
                  models={models.filter((m) => m.id !== "cse_march1")}
                />
                <p className="muted">
                  Both models exceed the 0.1% false-positive budget. Higher
                  recall does not confer deployment eligibility.
                </p>
                {models
                  .filter((m) => m.id === "cse_march1")
                  .map((m) => (
                    <div className="eligibility" key={m.id}>
                      <h3>Corrected CSE March 1 · historical replay</h3>
                      <p>
                        Recall <strong>{pct(m.metrics.recall)}</strong> · pooled
                        FPR <strong>{pct(m.metrics.fpr)}</strong> · worst-chunk
                        FPR <strong>{pct(m.metrics.worst_window_fpr)}</strong>
                      </p>
                      <p>{m.evidence_scope}</p>
                      <p>
                        Attack coverage is uneven: 15,346/16,586 NMAP attacks
                        detected; 1/35 Communication Victim Attacker events
                        detected. No live qualification.
                      </p>
                    </div>
                  ))}
              </section>
              <section className="panel">
                <h2>Controlled replay</h2>
                <p>
                  Run actual native model inference on the server-approved CSV
                  prefix. Source labels never enter the detector.
                </p>
                <label>
                  Research model
                  <select
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                  >
                    <option value="flow">Flow14 · frozen baseline</option>
                    <option value="hybrid">Hybrid38 · experimental</option>
                    <option value="cse_march1">
                      Corrected CSE March 1 · historical
                    </option>
                    <option value="active">
                      Approved historical profile version
                    </option>
                  </select>
                </label>
                <label>
                  Maximum flows
                  <input
                    type="number"
                    min={1}
                    max={10000}
                    value={count}
                    onChange={(e) => setCount(Number(e.target.value))}
                  />
                </label>
                <Button
                  onClick={() => void replay()}
                  disabled={
                    busy ||
                    (model === "cse_march1"
                      ? !cap.corrected_cse_replay
                      : model !== "active" && !cap.historical_replay)
                  }
                >
                  <Play size={16} />
                  Start historical replay
                </Button>
                {!cap.historical_replay && (
                  <p className="muted">
                    Server replay source is not configured.
                  </p>
                )}
                <div className="eligibility">
                  <span>Deployment eligibility</span>
                  <strong>NO QUALIFIED CANDIDATE</strong>
                  <p>No automatic promotion or constraint relaxation.</p>
                </div>
              </section>
            </div>
            <section className="panel">
              <h2>Replay runs</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Run</th>
                      <th>Model</th>
                      <th>State</th>
                      <th>Flows</th>
                      <th>Alarms</th>
                      <th>Inference batch p95</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview?.runs.map((r) => (
                      <tr key={r.id}>
                        <td title={r.id}>{r.id.slice(0, 8)}</td>
                        <td>{r.model}</td>
                        <td>{r.state}</td>
                        <td>{r.processed}</td>
                        <td>{r.alerts}</td>
                        <td>
                          {r.timings.inference_batch_p95_ms?.toFixed(2) ?? "—"}{" "}
                          ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {!overview?.runs.length && (
                <p className="empty">
                  No replay executed. Start a configured historical source to
                  populate this console.
                </p>
              )}
              <p className="muted">
                Batch timings exclude collector and browser delivery. A
                one-second batching rule is not an end-to-end guarantee.
              </p>
            </section>
          </>
        )}
        {(page === "Network replay" || page === "Alerts & review") && (
          <section className="panel">
            <div className="panel-title">
              <div>
                <h2>
                  {page === "Network replay"
                    ? "Completed-flow observations"
                    : "Unverified model alarms"}
                </h2>
                <p>
                  Latest 100 persisted observations · historical replay · binary
                  predictions only
                </p>
              </div>
              <input
                aria-label="Filter observations"
                placeholder="Filter address, port or model"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Port / protocol</th>
                    <th>Score</th>
                    <th>Decision</th>
                    <th>Review</th>
                  </tr>
                </thead>
                <tbody>
                  {displayed.map((f) => (
                    <tr key={f.id}>
                      <td>#{f.id}</td>
                      <td>{f.source}</td>
                      <td>{f.destination}</td>
                      <td>
                        {f.port} / {f.protocol}
                      </td>
                      <td>{f.score.toFixed(4)}</td>
                      <td>
                        <span className={f.alert ? "alarm" : "neutral"}>
                          {f.alert ? "Model alarm" : "No alarm"}
                        </span>
                      </td>
                      <td>
                        <button
                          className="text-button"
                          onClick={() => {
                            setSelected(f);
                            setEvidence("");
                            setReviewer("");
                          }}
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!displayed.length && (
              <p className="empty">
                No matching observations. An empty alert table is not proof that
                a network is safe.
              </p>
            )}
          </section>
        )}
        {selected && (
          <section className="panel review">
            <h2>Review observation #{selected.id}</h2>
            <p>
              Model score is not a calibrated probability or an attack-family
              prediction.
            </p>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void review();
              }}
            >
              <label>
                Verified label
                <select
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                >
                  <option value="1">Attack</option>
                  <option value="0">Benign</option>
                </select>
              </label>
              <label>
                Reviewer
                <input
                  required
                  maxLength={100}
                  value={reviewer}
                  onChange={(e) => setReviewer(e.target.value)}
                />
              </label>
              <label>
                Evidence / source of verification
                <textarea
                  required
                  minLength={10}
                  maxLength={2000}
                  value={evidence}
                  onChange={(e) => setEvidence(e.target.value)}
                />
              </label>
              <div className="flex gap-3">
                <Button disabled={busy} type="submit">
                  Save verified feedback
                </Button>
                <Button
                  variant="outline"
                  type="button"
                  onClick={() => setSelected(null)}
                >
                  Cancel
                </Button>
              </div>
            </form>
          </section>
        )}
        {page === "Model registry" && <RegistryPanel api={api} />}
        {page === "Model registry" &&
          models.map((m) => (
            <section className="panel" key={m.id}>
              <div className="panel-title">
                <div>
                  <h2>{m.method}</h2>
                  <p>
                    Frozen trusted artifact · {m.status} ·{" "}
                    {(m.model_bytes / 1024).toFixed(1)} KiB
                  </p>
                </div>
                <span className="alarm">NOT LIVE QUALIFIED</span>
              </div>
              <div className="model-metrics">
                <span>
                  Attack recall <strong>{pct(m.metrics.recall)}</strong>
                </span>
                <span>
                  Pooled FPR <strong>{pct(m.metrics.fpr)}</strong>
                </span>
                <span>
                  {m.window_label} FPR{" "}
                  <strong>{pct(m.metrics.worst_window_fpr)}</strong>
                </span>
              </div>
              <p>{m.evidence_scope}</p>
              <ul>
                {m.rejection_reasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <p className="muted">
                Evidence: {m.evidence_file}
                <br />
                SHA256: <code>{m.evidence_sha256}</code>
              </p>
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    await api(`models/${m.id}/promote`, {});
                  } catch (e) {
                    await refresh();
                    setNotice(
                      "Promotion blocked: " +
                        (e instanceof Error ? e.message : String(e)),
                    );
                  }
                }}
              >
                Check live eligibility
              </Button>
            </section>
          ))}
        {page === "Research evidence" && (
          <>
            <section className="panel">
              <h2>Research boundaries</h2>
              <p>
                Original benchmark reproduction and chronological
                cross-environment studies use different protocols. These results
                do not establish live performance or algorithmic novelty.
                Protected evaluation remains separate.
              </p>
              <p>
                Application integration is an engineering milestone; its
                scientific benefit must still be tested against simpler
                baselines.
              </p>
            </section>
            <section className="panel">
              <h2>Literature evidence registry</h2>
              {literature.map((l) => (
                <article className="literature" key={l.id}>
                  <span className="tag">{l.verification}</span>
                  <h3>
                    <a href={l.source} target="_blank" rel="noreferrer">
                      {l.title}
                    </a>
                  </h3>
                  <p>{l.reuse}</p>
                  <p className="muted">{l.limitations}</p>
                </article>
              ))}
              {!literature.length && (
                <p className="empty">
                  Reference verification not yet available.
                </p>
              )}
            </section>
          </>
        )}
        {page === "AutoML laboratory" && (
          <SearchLab request={api} available={cap.automl_jobs === true} />
        )}
        {page === "Live sensors" && <LiveSensors request={api} />}
        {page === "Network intelligence" && (
          <NetworkIntelligence request={api} />
        )}
        {page === "Capabilities" && (
          <section className="panel">
            <h2>Backend capability status</h2>
            <p>
              Unavailable capabilities stay unavailable. There are no simulated
              live metrics or automatically approved experimental detectors.
            </p>
            <div className="capabilities">
              {Object.entries(cap).map(([k, v]) => (
                <div key={k}>
                  <span>{k.replaceAll("_", " ")}</span>
                  <strong className={v === true ? "available" : "muted"}>
                    {typeof v === "boolean"
                      ? v
                        ? "Available"
                        : "Not integrated"
                      : String(v)}
                  </strong>
                </div>
              ))}
            </div>
          </section>
        )}
        {page === "Audit trail" && (
          <section className="panel">
            <h2>Persistent decision history</h2>
            {audit.map((a) => (
              <article className="audit" key={a.id}>
                <div>
                  <strong>{a.kind.replaceAll("_", " ")}</strong>
                  <time>{new Date(a.created).toLocaleString()}</time>
                </div>
                <pre>{JSON.stringify(a.detail, null, 2)}</pre>
              </article>
            ))}
            {!audit.length && (
              <p className="empty">No recorded operations yet.</p>
            )}
          </section>
        )}
        <footer>
          AutoShield AI · Evidence before deployment · Desktop research
          prototype
        </footer>
      </div>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
