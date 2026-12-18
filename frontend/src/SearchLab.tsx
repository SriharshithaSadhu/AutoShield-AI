import { useEffect, useState } from "react";
import { Button } from "./components/ui/button";
type Client = <T>(path: string, body?: unknown) => Promise<T>;
type Candidate = {
  ordinal: number;
  configuration: {
    n_estimators: number | null;
    num_leaves?: number;
    classifier_family?: string;
    feature_count?: number;
  };
  evidence: {
    selection_standardized_partial_auc: number;
    model_bytes: number;
    fit_s: number;
    artifact_sha256?: string;
    error?: string;
    feasibility?: {
      feasible: boolean;
      violations: { metric: string; value: number; limit: number }[];
    };
    optimization_metrics?: {
      weighted_f1: number;
      macro_f1: number;
      top_label_ece: number;
      p95_latency_ms_per_row: number;
    };
  };
};
type Job = {
  id: string;
  state: string;
  completed_candidates: number;
  request: { candidate_budget: number; algorithm?: string; seed?: number; telemetry_profile?: string };
  error?: string;
  result: {
    algorithm?: string;
    unique_evaluations?: number;
    proposal_calls?: number;
    duplicate_proposals?: number;
    stop_reason?: string;
    selected_ordinal?: number;
    selection_pareto_ordinals?: number[];
    train_rows?: number;
    selection_rows?: number;
    calibration_rows?: number;
    wall_s?: number;
    rejection_reasons?: string[];
    statistical_guarantee?: string;
    diagnostic?: {
      recall: number | null;
      fpr: number | null;
      precision: number;
      f1: number;
      worst_supported_10block_fpr: number | null;
      family_recall: Record<string, { rows: number; recall: number }>;
    };
  };
};
const rate = (v: number | null | undefined) =>
  v == null ? "Unavailable" : (v * 100).toFixed(3) + "%";
function ParetoProjection({
  candidates,
  front,
}: {
  candidates: Candidate[];
  front: number[];
}) {
  const points = candidates.filter(
    (c) =>
      Number.isFinite(c.evidence.model_bytes) &&
      Number.isFinite(c.evidence.selection_standardized_partial_auc),
  );
  if (!points.length) return null;
  const maximum = Math.max(
    ...points.map((c) => c.evidence.model_bytes / 1024),
    1,
  );
  return (
    <figure>
      <svg
        viewBox="0 0 700 250"
        role="img"
        aria-label="Candidate quality and model size projection"
        style={{ width: "100%", maxHeight: 300 }}
      >
        <line x1={60} y1={210} x2={675} y2={210} stroke="#94a3b8" />
        <line x1={60} y1={20} x2={60} y2={210} stroke="#94a3b8" />
        <text x={300} y={245} fill="#cbd5e1">
          Serialized size (KiB), max {maximum.toFixed(1)}
        </text>
        <text x={5} y={15} fill="#cbd5e1">
          Standardized partial AUC (0–1)
        </text>
        {[0, 0.5, 1].map((y) => (
          <text key={y} x={25} y={214 - y * 185} fill="#94a3b8">
            {y}
          </text>
        ))}
        {points.map((c) => (
          <g key={c.ordinal}>
            <circle
              cx={60 + (c.evidence.model_bytes / 1024 / maximum) * 600}
              cy={210 - c.evidence.selection_standardized_partial_auc * 185}
              r={front.includes(c.ordinal) ? 7 : 4}
              fill={c.evidence.feasibility?.feasible ? "#2dd4bf" : "#fbbf24"}
              stroke={front.includes(c.ordinal) ? "#fff" : "none"}
            >
              <title>
                Candidate {c.ordinal + 1}: partial AUC{" "}
                {c.evidence.selection_standardized_partial_auc.toFixed(5)},{" "}
                {(c.evidence.model_bytes / 1024).toFixed(1)} KiB.{" "}
                {front.includes(c.ordinal) ? "Nondominated" : "Other candidate"}
                ; not deployment qualification.
              </title>
            </circle>
          </g>
        ))}
      </svg>
      <figcaption>
        Quality/size projection. White outlines mark the persisted Pareto front;
        amber points are infeasible or not assessed by this search. Hover for
        actual measurements.
      </figcaption>
    </figure>
  );
}
export default function SearchLab({
  request,
  available,
}: {
  request: Client;
  available: boolean;
}) {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [detail, setDetail] = useState<{
    job: Job;
    candidates: Candidate[];
  } | null>(null);
  const [rows, setRows] = useState(5000);
  const [algorithm, setAlgorithm] = useState("mopso");
  const [budget, setBudget] = useState(8);
  const [seed, setSeed] = useState(42);
  const [runtime, setRuntime] = useState(120);
  const [memory, setMemory] = useState(768);
  const [minFeatures, setMinFeatures] = useState(4);
  const [maxFeatures, setMaxFeatures] = useState(14);
  const [families, setFamilies] = useState("both");
  const [minRecall, setMinRecall] = useState(0.5);
  const [maxFpr, setMaxFpr] = useState(0.001);
  const [contract, setContract] = useState<unknown>();
  const [profile, setProfile] = useState("nf_physical14");
  const [nativeDatasets, setNativeDatasets] = useState<{id:string;name:string}[]>([]);
  const [nativeId, setNativeId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function load() {
    try {
      setJobs(await request<Job[]>("searches"));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }
  useEffect(() => {
    void load();
    void request("search-space")
      .then((value) => {
        setContract(value);
        const datasets = (value as {native_datasets?:{id:string;name:string}[]}).native_datasets ?? [];
        setNativeDatasets(datasets);
        setNativeId(datasets[0]?.id ?? "");
      })
      .catch((e) => setError(String(e)));
    const t = setInterval(() => void load(), 2000);
    return () => clearInterval(t);
  }, []);
  async function inspect(id: string) {
    try {
      setDetail(await request("searches/" + id));
      setError("");
    } catch (e) {
      setError(String(e));
    }
  }
  async function start() {
    setBusy(true);
    try {
      const j = await request<{ id: string }>("searches", {
        algorithm,
        candidate_budget: algorithm === "fixed_reference_bank" ? 2 : budget,
        fit_rows: rows,
        validation_rows: 2000,
        seed,
        runtime_budget_s: runtime,
        memory_budget_mib: memory,
        ...(profile === "autoshield_native16_v1" ? {
          telemetry_profile: profile, dataset: "registered_native", native_dataset_id: nativeId,
        } : {}),
        ...(profile === "autoshield_native16_v1" || algorithm === "fixed_reference_bank"
          ? {}
          : {
              feature_min: minFeatures,
              feature_max: maxFeatures,
              classifiers:
                families === "both" ? ["lightgbm", "extra_trees"] : [families],
              constraints: {
                min_recall: minRecall,
                max_fpr: maxFpr,
                max_model_mib: 1.5,
                max_batch_p95_ms_per_row: 5,
              },
            }),
      });
      await load();
      await inspect(j.id);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    if (
      !detail ||
      !["queued", "running", "cancel_requested"].includes(detail.job.state)
    )
      return;
    const t = setInterval(() => void inspect(detail.job.id), 1000);
    return () => clearInterval(t);
  }, [detail?.job.id, detail?.job.state]);
  return (
    <>
      <section className="panel">
        <h2>Bounded AutoML-MOO search</h2>
        <p>
          Existing feasibility-first MOPSO, matched-budget uniform random
          search, or the fixed LightGBM reference bank. Optimizer jobs select a
          train-ranked feature subset, classifier family and bounded
          hyperparameters. No optimizer superiority is assumed.
        </p>
        <div className="two-col">
          <label>Representation
            <select aria-label="Representation" value={profile} onChange={e=>setProfile(e.target.value)}>
              <option value="nf_physical14">Historical NF physical14</option>
              <option value="autoshield_native16_v1" disabled={!nativeDatasets.length}>Native16 · experimental development</option>
            </select>
          </label>
          {profile === "autoshield_native16_v1" && <label>Approved native manifest
            <select aria-label="Approved native manifest" value={nativeId} onChange={e=>setNativeId(e.target.value)}>{nativeDatasets.map(d=><option key={d.id} value={d.id}>{d.name}</option>)}</select>
            <small>Frozen complete sessions; row/feature controls apply to NF only. Native bank: logistic + ExtraTrees; search: ExtraTrees, train-only top 8–16. Original constraints remain fixed. Previously scored development; no live approval.</small>
          </label>}
          <label>
            Search algorithm
            <select
              value={algorithm}
              onChange={(e) => setAlgorithm(e.target.value)}
            >
              <option value="mopso">MOPSO · original research engine</option>
              <option value="random">
                Uniform random · matched unique budget
              </option>
              <option value="fixed_reference_bank">
                {profile === "nf_physical14" ? "Fixed reference bank · two LightGBM configurations" : "Fixed native bank · logistic and ExtraTrees"}
              </option>
            </select>
          </label>
          <label>
            Unique candidate budget
            <input
              type="number"
              min={2}
              max={16}
              disabled={algorithm === "fixed_reference_bank"}
              value={algorithm === "fixed_reference_bank" ? 2 : budget}
              onChange={(e) => setBudget(Number(e.target.value))}
            />
          </label>
          <label>
            Seed
            <input
              type="number"
              min={0}
              max={2147483640}
              value={seed}
              onChange={(e) => setSeed(Number(e.target.value))}
            />
          </label>
          <label>
            Runtime budget (seconds, cooperative)
            <input
              type="number"
              min={5}
              max={300}
              value={runtime}
              onChange={(e) => setRuntime(Number(e.target.value))}
            />
          </label>
          <label>
            Search process RSS limit (MiB, cooperative)
            <input
              type="number"
              min={256}
              max={1024}
              value={memory}
              onChange={(e) => setMemory(Number(e.target.value))}
            />
          </label>
        </div>
        {profile === "nf_physical14" && algorithm !== "fixed_reference_bank" && (
          <div className="two-col">
            <label>
              Classifier families
              <select
                value={families}
                onChange={(e) => setFamilies(e.target.value)}
              >
                <option value="both">LightGBM + Extra Trees</option>
                <option value="lightgbm">LightGBM</option>
                <option value="extra_trees">Extra Trees</option>
              </select>
            </label>
            <label>
              Minimum selected features
              <input
                type="number"
                min={1}
                max={14}
                value={minFeatures}
                onChange={(e) => setMinFeatures(Number(e.target.value))}
              />
            </label>
            <label>
              Maximum selected features
              <input
                type="number"
                min={1}
                max={14}
                value={maxFeatures}
                onChange={(e) => setMaxFeatures(Number(e.target.value))}
              />
            </label>
            <label>
              Selection recall floor (fraction)
              <input
                type="number"
                step={0.01}
                min={0}
                max={1}
                value={minRecall}
                onChange={(e) => setMinRecall(Number(e.target.value))}
              />
            </label>
            <label>
              Selection FPR cap (fraction)
              <input
                type="number"
                step={0.0001}
                min={0.000001}
                max={0.99}
                value={maxFpr}
                onChange={(e) => setMaxFpr(Number(e.target.value))}
              />
            </label>
          </div>
        )}
        <p className="muted">
          Fit → chronological selection → lock winner → separate benign
          calibration → later development diagnostic. The NF diagnostic period
          was previously explored; it is not independent validation. No
          protected UNSW data are used.
        </p>
        {profile === "nf_physical14" && <label>
          Maximum fitting observations
          <input
            aria-label="Maximum fitting observations"
            type="number"
            min={500}
            max={10000}
            value={rows}
            onChange={(e) => setRows(Number(e.target.value))}
          />
        </label>}
        <Button disabled={busy || (profile === "nf_physical14" ? !available : !nativeId)} onClick={() => void start()}>
          {algorithm === "fixed_reference_bank"
            ? "Run bounded reference job"
            : "Run bounded optimizer job"}
        </Button>
        {!available && profile === "nf_physical14" && (
          <p className="muted">
            The server's approved chronological development caches are not
            configured.
          </p>
        )}
        {profile === "autoshield_native16_v1" ? <p className="muted">
          One isolated native job at a time. Frozen full-session partitions; train-only mutual-information ranking. Selection uses a train-tail benign-maximum operating point, feasibility violations, partial AUC and size. The selected models are calibrated on a separate session before previously scored development diagnostics. No independent validation or live approval.
        </p> : (        <p className="muted">
          One compute job at a time. MOPSO preserves weighted/macro F1,
          calibration error, batch latency, size and fit-time objectives at
          selection threshold 0.5. Final selection is from the feasible-first
          front using partial AUC/size ties; the reference bank uses partial
          AUC/size only. Separate final calibration can change the operating
          point. Neither selection nor fit consumes calibration or diagnostic
          labels.
        </p>)}

        {contract != null && (
          <details>
            <summary>Exact search space, units and enforcement limits</summary>
            <pre>{JSON.stringify(contract, null, 2)}</pre>
          </details>
        )}
      </section>
      {error && (
        <div role="alert" className="error">
          {error}
        </div>
      )}
      <section className="panel">
        <h2>Persistent search history</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Job</th>
                <th>State</th>
                <th>Algorithm / seed</th>
                <th>Candidates</th>
                <th>Evidence</th>
                <th>Control</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td>{j.id.slice(0, 8)}</td>
                  <td>{j.state}</td>
                  <td>
                    {j.request.algorithm ?? "fixed_reference_bank"} /{" "}
                    {j.request.seed ?? "—"}
                  </td>
                  <td>
                    {j.completed_candidates}/{j.request.candidate_budget}
                  </td>
                  <td>
                    <button
                      className="text-button"
                      onClick={() => void inspect(j.id)}
                    >
                      Inspect job
                    </button>
                  </td>
                  <td>
                    {["queued", "running"].includes(j.state) && (
                      <button
                        className="text-button"
                        onClick={async () => {
                          try {
                            await request("searches/" + j.id + "/cancel", {});
                            await load();
                            await inspect(j.id);
                          } catch (e) {
                            setError(String(e));
                          }
                        }}
                      >
                        Request cancellation
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!jobs.length && <p className="empty">No bounded search has run.</p>}
      </section>
      {detail && (
        <section className="panel">
          <h2>Candidate evidence · {detail.job.state}</h2>
          <p>
            Job {detail.job.id.slice(0, 8)} · selection quality and serialized
            model cost
          </p>
          <p>
            Algorithm: {detail.job.result.algorithm ?? "fixed_reference_bank"} ·
            proposals {detail.job.result.proposal_calls ?? "—"} · duplicates{" "}
            {detail.job.result.duplicate_proposals ?? "—"} · unique evaluations{" "}
            {detail.job.completed_candidates}.{" "}
            {detail.job.result.stop_reason ?? ""}
          </p>
          <ParetoProjection
            candidates={detail.candidates}
            front={detail.job.result.selection_pareto_ordinals ?? []}
          />
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Candidate</th>
                  <th>Family / trees / features</th>
                  <th>Standardized partial AUC</th>
                  <th>Model size</th>
                  <th>Fit time</th>
                  <th>Local research artifact</th>
                  <th>Constraints / objectives</th>
                  <th>Selection trade-off</th>
                </tr>
              </thead>
              <tbody>
                {detail.candidates.map((c) => (
                  <tr key={c.ordinal}>
                    <td>
                      {c.ordinal + 1}
                      {detail.job.result.selected_ordinal === c.ordinal
                        ? " · selected"
                        : ""}
                    </td>
                    <td>
                      {c.configuration.classifier_family ?? "lightgbm"} /{" "}
                      {c.configuration.n_estimators ?? "—"} /{" "}
                      {c.configuration.feature_count ?? 14}
                    </td>
                    <td>
                      {c.evidence.selection_standardized_partial_auc?.toFixed(
                        5,
                      ) ?? "Failed"}
                    </td>
                    <td>
                      {c.evidence.model_bytes != null
                        ? (c.evidence.model_bytes / 1024).toFixed(1) + " KiB"
                        : "—"}
                    </td>
                    <td>{c.evidence.fit_s?.toFixed(3) ?? "—"} s</td>
                    <td title={c.evidence.artifact_sha256}>
                      {c.evidence.artifact_sha256
                        ? "SHA256 " +
                          c.evidence.artifact_sha256.slice(0, 12) +
                          "…"
                        : "Measurements only"}
                    </td>
                    <td className="candidate-objectives">
                      {c.evidence.error ??
                        (c.evidence.feasibility
                          ? c.evidence.feasibility.feasible
                            ? "Selection feasible"
                            : c.evidence.feasibility.violations
                                .map((v) => v.metric)
                                .join(", ")
                          : "Reference only")}
                      {c.evidence.optimization_metrics && (
                        <small>
                          Weighted F1{" "}
                          {rate(c.evidence.optimization_metrics.weighted_f1)} ·
                          macro F1{" "}
                          {rate(c.evidence.optimization_metrics.macro_f1)} · ECE{" "}
                          {c.evidence.optimization_metrics.top_label_ece.toFixed(
                            4,
                          )}{" "}
                          · batch p95/row{" "}
                          {c.evidence.optimization_metrics.p95_latency_ms_per_row.toFixed(
                            5,
                          )}{" "}
                          ms
                        </small>
                      )}
                    </td>
                    <td>
                      {detail.job.result.selection_pareto_ordinals?.includes(
                        c.ordinal,
                      )
                        ? "Nondominated"
                        : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted">
            {detail.job.request.telemetry_profile === "autoshield_native16_v1" ? "Native nondominated markers show the selection partial-AUC/size projection, not the full MOPSO archive or deployment eligibility. The full optimizer records remain in the job evidence. " : "Standardized partial AUC is not attack recall. Nondominated describes the original six-objective front for optimizer jobs (AUC/size for reference jobs), not deployment eligibility. "}
            The chart is a two-dimensional projection; an infeasible front is not qualification.
          </p>
          {detail.job.error && <p role="alert">{detail.job.error}</p>}
          {detail.job.result.diagnostic && (
            <>
              <h3>Later development diagnostic</h3>
              <div className="model-metrics">
                <span>
                  Attack recall
                  <strong>{rate(detail.job.result.diagnostic.recall)}</strong>
                </span>
                <span>
                  False-positive rate
                  <strong>{rate(detail.job.result.diagnostic.fpr)}</strong>
                </span>
                <span>
                  Worst supported sample block
                  <strong>
                    {rate(
                      detail.job.result.diagnostic.worst_supported_10block_fpr,
                    )}
                  </strong>
                </span>
              </div>
              <p className="muted">
                Ten chronological sample blocks with at least 20 benign records
                each; not fixed-duration capture windows. {detail.job.request.telemetry_profile === "autoshield_native16_v1" ? "Native calibration uses every admitted benign record in the separate frozen calibration session; no row subsampling." : "Calibration uses at most 5,000 separately sampled benign observations and the maximum observed score."}
              </p>
              <div className="eligibility">
                <strong>NO QUALIFIED CANDIDATE</strong>
                <p>No automatic deployment or constraint relaxation.</p>
              </div>
              <ul>
                {detail.job.result.rejection_reasons?.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <p className="muted">{detail.job.result.statistical_guarantee}</p>
              <h3>Per-family diagnostic recall</h3>
              {Object.entries(
                detail.job.result.diagnostic.family_recall || {},
              ).map(([f, v]) => (
                <p key={f}>
                  {f}: {rate(v.recall)} ({v.rows.toLocaleString()} labeled
                  development observations)
                </p>
              ))}
            </>
          )}
        </section>
      )}
    </>
  );
}
