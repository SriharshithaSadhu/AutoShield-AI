import { useEffect, useState } from "react";
import { Button } from "./components/ui/button";
type Client = <T>(path: string, body?: unknown) => Promise<T>;
type Candidate = {
  ordinal: number;
  configuration: { n_estimators: number; num_leaves: number };
  evidence: {
    selection_standardized_partial_auc: number;
    model_bytes: number;
    fit_s: number;
    artifact_sha256?: string;
  };
};
type Job = {
  id: string;
  state: string;
  completed_candidates: number;
  request: { candidate_budget: number };
  error?: string;
  result: {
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
        candidate_budget: 2,
        fit_rows: rows,
        validation_rows: 2000,
        seed: 42,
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
        <h2>Bounded reference search</h2>
        <p>
          Two fixed LightGBM configurations, a shared 14-feature representation,
          and seed 42. This integrates the search lifecycle; it is not a new
          optimizer or a full MOPSO campaign.
        </p>
        <p className="muted">
          Fit → chronological selection → lock winner → separate benign
          calibration → later development diagnostic. The NF diagnostic period
          was previously explored; it is not independent validation. No
          protected UNSW data are used.
        </p>
        <label>
          Maximum fitting observations
          <input
            aria-label="Maximum fitting observations"
            type="number"
            min={500}
            max={10000}
            value={rows}
            onChange={(e) => setRows(Number(e.target.value))}
          />
        </label>
        <Button disabled={!available || busy} onClick={() => void start()}>
          Run bounded reference job
        </Button>
        {!available && (
          <p className="muted">
            The server's approved chronological development caches are not
            configured.
          </p>
        )}
        <p className="muted">
          One compute job at a time. Candidate choice uses selection partial AUC
          at 0.1% FPR, then model size. It does not use final calibration or
          diagnostic outcomes.
        </p>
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
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Candidate</th>
                  <th>Trees / leaves</th>
                  <th>Standardized partial AUC</th>
                  <th>Model size</th>
                  <th>Fit time</th>
                  <th>Local research artifact</th>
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
                      {c.configuration.n_estimators} /{" "}
                      {c.configuration.num_leaves}
                    </td>
                    <td>
                      {c.evidence.selection_standardized_partial_auc.toFixed(5)}
                    </td>
                    <td>{(c.evidence.model_bytes / 1024).toFixed(1)} KiB</td>
                    <td>{c.evidence.fit_s.toFixed(3)} s</td>
                    <td title={c.evidence.artifact_sha256}>
                      {c.evidence.artifact_sha256
                        ? "SHA256 " +
                          c.evidence.artifact_sha256.slice(0, 12) +
                          "…"
                        : "Measurements only"}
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
            Standardized partial AUC is not attack recall. Nondominated
            describes selection AUC versus size, not deployment eligibility.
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
                each; not fixed-duration capture windows. Calibration uses at
                most 5,000 separately sampled benign observations and the
                maximum observed score.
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
