import { useEffect, useState } from "react";
import { Button } from "./components/ui/button";
type Sensor = {
  id: string;
  name: string;
  adapter: string;
  interface: string;
  online: boolean;
  operational_state: string;
  observation_count: number;
  heartbeat_age_s: number | null;
  health: {
    polls?: number;
    collection_errors?: number;
    queue_dropped?: number;
    delivery_errors?: number;
    rss_bytes?: number;
    last_error?: string;
    collecting?: boolean;
    process_cpu_s?: number;
    poll_p95_ms?: number | null;
    queue_depth?: number;
  };
  contract: {
    fields: string[];
    model_compatibility: Record<string, { status: string; reason: string }>;
  };
};
type Event = {
  id: number;
  sensor_id: string;
  observed_at: string;
  received_at: string;
  data: {
    local_address: string;
    remote_address: string | null;
    local_port: number;
    remote_port: number | null;
    transport: string;
    connection_state: string;
  };
};
export default function LiveSensors({
  request,
}: {
  request: <T>(path: string, body?: unknown) => Promise<T>;
}) {
  const [sensors, setSensors] = useState<Sensor[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [name, setName] = useState("Local loopback observer");
  const [authorization, setAuthorization] = useState(false);
  const [enrollment, setEnrollment] = useState<{
    id: string;
    sensor_token: string;
  } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function load() {
    try {
      const [s, e] = await Promise.all([
        request<Sensor[]>("sensors"),
        request<Event[]>("live-observations"),
      ]);
      // This page describes socket-table semantics; packet/signature sources
      // have their own provenance-scoped view in Network intelligence.
      setSensors(
        s.filter((sensor) => sensor.adapter === "connection_table_v1"),
      );
      setEvents(e);
    } catch (e) {
      setError(String(e));
    }
  }
  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 3000);
    return () => clearInterval(timer);
  }, []);
  async function enroll() {
    setBusy(true);
    try {
      setEnrollment(
        await request("sensors", {
          name,
          interface: "loopback",
          authorized_interface: authorization,
        }),
      );
      setAuthorization(false);
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <section className="panel">
        <h2>Live telemetry · sensor management</h2>
        <p>
          Real host socket-state observations, separate from historical replay
          and research. This adapter does not capture packets, measure complete
          flows or perform intrusion detection. No green network-safe verdict is
          inferred from missing alerts.
        </p>
        <p>
          Visibility is limited to sockets on the sensor host. Forwarded LAN
          traffic and short connections between polls may be invisible.
        </p>
        <div className="eligibility">
          <strong>TELEMETRY ONLY · NO COMPATIBLE QUALIFIED LIVE MODEL</strong>
          <p>
            Local/remote socket endpoints are not forward/backward flow
            semantics. Historical CSE and NF models are explicitly incompatible
            with this adapter.
          </p>
        </div>
        <label>
          Sensor display name
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={100}
          />
        </label>
        <label className="approval-row">
          <input
            type="checkbox"
            checked={authorization}
            onChange={(e) => setAuthorization(e.target.checked)}
          />
          I authorize observation of this computer's loopback sockets
        </label>
        <Button
          disabled={!authorization || !name.trim() || busy}
          onClick={() => void enroll()}
        >
          Enroll loopback sensor
        </Button>
        <p>
          Enrollment issues a least-privilege sensor token; it does not remotely
          start a collector. Run the local agent yourself using the documented
          command.
        </p>
        {enrollment && (
          <div className="eligibility">
            <strong>Private sensor token · shown once</strong>
            <p>
              Keep this credential private. Closing this panel removes it from
              the browser state; the server stores a hash.
            </p>
            <pre>
              Sensor ID: {enrollment.id}
              {"\n"}AUTOSHIELD_SENSOR_TOKEN={enrollment.sensor_token}
              {"\n"}python -m autoshield.sensor_agent --server
              http://127.0.0.1:8000 --sensor-id {enrollment.id} --interface
              loopback
            </pre>
            <Button variant="outline" onClick={() => setEnrollment(null)}>
              Hide private enrollment credential
            </Button>
          </div>
        )}
      </section>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      <section className="panel">
        <h2>Registered sensors</h2>
        {!sensors.length && (
          <p>
            No sensors enrolled. Sensor disconnected; live detection
            unavailable.
          </p>
        )}
        {sensors.map((s) => (
          <article className="eligibility" key={s.id}>
            <h3>
              {s.name} · {s.operational_state.replaceAll("_", " ")}
            </h3>
            <p>
              {s.adapter} · interface {s.interface} · heartbeat{" "}
              {s.heartbeat_age_s === null
                ? "never"
                : s.heartbeat_age_s.toFixed(1) + " seconds ago"}
            </p>
            <p>
              Persisted socket-state observations: {s.observation_count} · polls{" "}
              {s.health.polls ?? "—"} · collection errors{" "}
              {s.health.collection_errors ?? "unknown"} · queue drops{" "}
              {s.health.queue_dropped ?? "unknown"} · delivery errors{" "}
              {s.health.delivery_errors ?? "unknown"} · agent RSS{" "}
              {s.health.rss_bytes
                ? (s.health.rss_bytes / 1024 ** 2).toFixed(1) + " MiB"
                : "unknown"}
            </p>
            {s.health.last_error && (
              <p>Collector error: {s.health.last_error}</p>
            )}
            <p>
              Reported process CPU time:{" "}
              {s.health.process_cpu_s?.toFixed(3) ?? "unknown"} s · collection
              poll p95: {s.health.poll_p95_ms?.toFixed(2) ?? "unknown"} ms ·
              queued observations at heartbeat:{" "}
              {s.health.queue_depth ?? "unknown"}.
            </p>
            <p>
              Available fields: {s.contract.fields.join(", ")}. Packet drops are
              unavailable; short connections may be missed between polls.
            </p>
            {Object.entries(s.contract.model_compatibility).map(([m, c]) => (
              <p key={m}>
                {m}: {c.status.replaceAll("_", " ")} · {c.reason}
              </p>
            ))}
            <Button
              variant="outline"
              onClick={async () => {
                try {
                  await request(`sensors/${s.id}/disable`, {});
                  await load();
                } catch (e) {
                  setError(String(e));
                }
              }}
            >
              Disable sensor credential
            </Button>
          </article>
        ))}
      </section>
      <section className="panel">
        <h2>Live socket observations</h2>
        <p>
          OS polling timestamps and server receipt timestamps; no model score,
          attack label or packet payload. Counters are socket state changes, not
          packet/flow throughput.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Observed (UTC)</th>
                <th>Local socket</th>
                <th>Remote socket</th>
                <th>Transport / state</th>
                <th>Received (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.id}>
                  <td>{e.observed_at}</td>
                  <td>
                    {e.data.local_address}:{e.data.local_port}
                  </td>
                  <td>
                    {e.data.remote_address
                      ? `${e.data.remote_address}:${e.data.remote_port}`
                      : "not connected"}
                  </td>
                  <td>
                    {e.data.transport} / {e.data.connection_state}
                  </td>
                  <td>{e.received_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!events.length && (
          <p>
            No actual telemetry received. No simulated observations are
            inserted.
          </p>
        )}
      </section>
    </>
  );
}
