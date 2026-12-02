import { useEffect, useState } from "react";
import { Button } from "./components/ui/button";

type Assessment = {
  state: string;
  eligible: boolean;
  reasons: string[];
  guarantee: string;
};
type Version = {
  id: string;
  model_id: string;
  state: string;
  artifact_sha256: string;
  assessments: Record<string, Assessment>;
  evidence: {
    per_family: Record<string, { attacks: number; tp: number; recall: number }>;
    status_note: string;
  };
};
type Active = {
  profile: string;
  version_id: string;
  previous_id: string | null;
  revision: number;
};
type Data = {
  versions: Version[];
  active: Active[];
  history: {
    id: number;
    profile: string;
    action: string;
    version_id: string;
    reason: string;
    revision: number;
  }[];
};
export default function RegistryPanel({
  api,
}: {
  api: <T>(path: string, body?: unknown) => Promise<T>;
}) {
  const [data, setData] = useState<Data>();
  const [profile, setProfile] = useState("desktop_historical_replay");
  const [reason, setReason] = useState("");
  const [approved, setApproved] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  async function refresh() {
    setData(await api<Data>("registry"));
  }
  useEffect(() => {
    void refresh().catch((e) => setMessage(String(e)));
  }, []);
  const active = data?.active.find((a) => a.profile === profile);
  async function change(version?: string) {
    setBusy(true);
    try {
      await api(`deployments/${profile}/${version ? "promote" : "rollback"}`, {
        approved,
        reason,
        expected_revision: active?.revision ?? 0,
        ...(version ? { version_id: version } : {}),
      });
      setApproved(false);
      setReason("");
      setMessage(
        "Historical profile pointer updated. Running jobs retain their pinned version. No live sensor was activated.",
      );
      await refresh();
    } catch (e) {
      setMessage(String(e));
      await refresh();
    } finally {
      setBusy(false);
    }
  }
  const canApprove = approved && reason.trim().length >= 10 && !busy;
  return (
    <section className="panel">
      <h2>Versioned model lifecycle</h2>
      <p>
        Qualification is specific to a profile and measured environment.
        Historical replay compliance does not establish independent-network
        performance or future false-positive guarantees.
      </p>
      <label>
        Qualification profile
        <select
          value={profile}
          onChange={(e) => {
            setProfile(e.target.value);
            setApproved(false);
          }}
        >
          <option value="desktop_historical_replay">
            Desktop historical replay
          </option>
          <option value="desktop_live">
            Desktop live · independent evidence required
          </option>
        </select>
      </label>
      <p>
        Active version: <code>{active?.version_id ?? "None"}</code> · revision{" "}
        {active?.revision ?? 0}
      </p>
      <label>
        Approval reason
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Explain the specific approved replay use"
        />
      </label>
      <label className="approval-row">
        <input
          type="checkbox"
          checked={approved}
          onChange={(e) => setApproved(e.target.checked)}
        />{" "}
        I explicitly approve changing this profile's active model
      </label>
      <div className="actions">
        <Button
          variant="outline"
          disabled={!canApprove || !active?.previous_id}
          onClick={() => void change()}
        >
          Roll back previous version
        </Button>
        <Button
          variant="outline"
          disabled={busy}
          onClick={() => void refresh().catch((e) => setMessage(String(e)))}
        >
          Refresh qualification
        </Button>
      </div>
      {message && <p role="status">{message}</p>}
      {data?.versions.map((v) => {
        const a = v.assessments[profile];
        return (
          <article key={v.id} className="eligibility">
            <h3>
              {v.model_id} · {a.state.replaceAll("_", " ")}
            </h3>
            <p>
              Lifecycle: {v.state} · <code>{v.id}</code>
            </p>
            <p>
              SHA256: <code>{v.artifact_sha256}</code>
            </p>
            <ul>
              {a.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
            <p className="muted">{a.guarantee}</p>
            {Object.entries(v.evidence.per_family).map(([name, f]) => (
              <p key={name}>
                {name}:{" "}
                {typeof f.tp === "number" && typeof f.attacks === "number"
                  ? `${f.tp}/${f.attacks} attacks detected`
                  : "recall"}
                {typeof f.recall === "number"
                  ? ` (${(f.recall * 100).toFixed(2)}%)`
                  : ""}
              </p>
            ))}
            <Button
              disabled={
                !canApprove || !a.eligible || active?.version_id === v.id
              }
              onClick={() => void change(v.id)}
            >
              Approve eligible version
            </Button>
          </article>
        );
      })}
      <h3>Promotion and rollback history</h3>
      {data?.history.length ? (
        data.history.map((h) => (
          <p key={h.id}>
            {h.action} · {h.profile} · revision {h.revision} · {h.version_id} ·{" "}
            {h.reason}
          </p>
        ))
      ) : (
        <p>No approved model switches recorded.</p>
      )}
    </section>
  );
}
