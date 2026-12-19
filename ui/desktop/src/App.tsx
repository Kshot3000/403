import { useEffect, useState } from "react";
import {
  getSnapshot,
  minimizeToTray,
  removeFirewallRule,
  restoreQuarantine,
  resumeProcess,
} from "./ipc/bridge";
import type { DesktopSnapshot } from "./ipc/types";
import { formatRisk, pendingRollback } from "./state/alerts";
import { restorableEntries, vaultLabel } from "./state/quarantine";

type Tab = "dashboard" | "alerts" | "quarantine" | "settings";

export default function App() {
  const [tab, setTab] = useState<Tab>("dashboard");
  const [snapshot, setSnapshot] = useState<DesktopSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function refresh() {
    try {
      setSnapshot(await getSnapshot());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function run(action: () => Promise<{ detail?: string; snapshot?: DesktopSnapshot } | DesktopSnapshot>) {
    try {
      const result = await action();
      if ("snapshot" in result && result.snapshot) {
        setSnapshot(result.snapshot);
        setNotice(result.detail ?? null);
      } else {
        setSnapshot(result as DesktopSnapshot);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const pillClass = snapshot?.tray_state ?? "disconnected";

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <span>◇</span> 403
        </div>
        <div className="product">LOCAL AI ENDPOINT DEFENSE</div>
        <div className={`pill ${pillClass}`}>
          {snapshot?.protection_label ?? "Loading"}
        </div>
      </header>

      <nav className="tabs" aria-label="Console">
        {(
          [
            ["dashboard", "Dashboard"],
            ["alerts", "Alerts & Rollback"],
            ["quarantine", "Quarantine Vault"],
            ["settings", "Offline / Models"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-current={tab === id ? "page" : undefined}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      {error ? <p className="error">{error}</p> : null}
      {notice ? <p className="banner">{notice}</p> : null}

      {tab === "dashboard" && snapshot ? (
        <Dashboard snapshot={snapshot} onTray={() => run(() => minimizeToTray())} />
      ) : null}
      {tab === "alerts" && snapshot ? (
        <Alerts
          snapshot={snapshot}
          onResume={(pid) => run(() => resumeProcess(pid))}
          onUnblock={(pid) => run(() => removeFirewallRule(pid))}
          onRestore={(id) => run(() => restoreQuarantine(id))}
        />
      ) : null}
      {tab === "quarantine" && snapshot ? (
        <Quarantine
          snapshot={snapshot}
          onRestore={(id) => run(() => restoreQuarantine(id))}
        />
      ) : null}
      {tab === "settings" && snapshot ? <Settings snapshot={snapshot} /> : null}
    </div>
  );
}

function Dashboard({
  snapshot,
  onTray,
}: {
  snapshot: DesktopSnapshot;
  onTray: () => void;
}) {
  return (
    <>
      <dl className="status-grid" aria-label="Service status">
        <div>
          <dt>SERVICE</dt>
          <dd>{snapshot.connected ? snapshot.service_name : "Not connected"}</dd>
        </div>
        <div>
          <dt>PIPE</dt>
          <dd>{snapshot.pipe_name}</dd>
        </div>
        <div>
          <dt>LEARNING MODE</dt>
          <dd>
            {snapshot.learning_mode
              ? `${Math.ceil(snapshot.learning_remaining_secs / 3600)}h remaining`
              : "Off"}
          </dd>
        </div>
        <div>
          <dt>ALERTS</dt>
          <dd>{snapshot.alert_count}</dd>
        </div>
      </dl>
      <section className="panel">
        <h2>Live shield</h2>
        <p className="meta">
          Protection stays on this PC. Tray state is {snapshot.tray_state.replaceAll("_", " ")}.
          Active budget {snapshot.ram_budget_mb} MB
          {snapshot.window_mode === "hidden_to_tray" ? " (tray)" : ""}.
        </p>
        <div className="actions">
          <button className="ghost" type="button" onClick={onTray}>
            Minimize to tray
          </button>
        </div>
      </section>
    </>
  );
}

function Alerts({
  snapshot,
  onResume,
  onUnblock,
  onRestore,
}: {
  snapshot: DesktopSnapshot;
  onResume: (pid: number) => void;
  onUnblock: (pid: number) => void;
  onRestore: (id: number) => void;
}) {
  return (
    <section className="panel">
      <h2>Alerts and 1-click rollback</h2>
      {snapshot.incidents.map((incident) => {
        const action = pendingRollback(incident);
        return (
          <article className="incident" key={incident.alert.id}>
            <header>
              <strong>
                {incident.alert.image_name ?? "unknown"} · PID {incident.alert.pid ?? "—"}
              </strong>
              <span>Tier 1 {formatRisk(incident.risk_score)}</span>
            </header>
            <p>{incident.tier2_summary ?? incident.alert.summary}</p>
            <p className="meta">
              Tier 2 verdict: {incident.tier2_verdict ?? "pending"} · {incident.alert.rule_id}
            </p>
            <div className="actions">
              {action === "resume_process" && incident.alert.pid !== null ? (
                <button
                  className="primary"
                  type="button"
                  onClick={() => onResume(incident.alert.pid as number)}
                >
                  Resume process
                </button>
              ) : null}
              {incident.firewall_rule && incident.alert.pid !== null ? (
                <button
                  className="ghost"
                  type="button"
                  onClick={() => onUnblock(incident.alert.pid as number)}
                >
                  Remove {incident.firewall_rule}
                </button>
              ) : null}
              {incident.quarantine_id !== null ? (
                <button
                  className="ghost"
                  type="button"
                  onClick={() => onRestore(incident.quarantine_id as number)}
                >
                  Restore from vault
                </button>
              ) : null}
            </div>
          </article>
        );
      })}
    </section>
  );
}

function Quarantine({
  snapshot,
  onRestore,
}: {
  snapshot: DesktopSnapshot;
  onRestore: (id: number) => void;
}) {
  const pending = restorableEntries(snapshot.quarantine);
  return (
    <section className="panel">
      <h2>Quarantine vault</h2>
      <p className="meta">{snapshot.vault_dir} · SYSTEM-only DACLs · AES-256-GCM</p>
      {snapshot.quarantine.map((entry) => (
        <article className="vault-row" key={entry.id}>
          <header>
            <strong>{entry.original_path}</strong>
            <span>{vaultLabel(entry)}</span>
          </header>
          <p className="meta">
            SHA-256 {entry.sha256} · {entry.vault_path}
          </p>
          {!entry.restored ? (
            <div className="actions">
              <button className="primary" type="button" onClick={() => onRestore(entry.id)}>
                Restore
              </button>
            </div>
          ) : null}
        </article>
      ))}
      {pending.length === 0 ? <p className="banner">No isolated files remain.</p> : null}
    </section>
  );
}

function Settings({ snapshot }: { snapshot: DesktopSnapshot }) {
  return (
    <section className="panel">
      <h2>Offline and local models</h2>
      <dl className="status-grid">
        <div>
          <dt>OFFLINE</dt>
          <dd>{snapshot.model.offline ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>CLOUD CALLS</dt>
          <dd>{snapshot.model.cloud_calls ? "Enabled" : "None"}</dd>
        </div>
        <div>
          <dt>TIER 1</dt>
          <dd>
            {snapshot.model.tier1_model} · {snapshot.model.tier1_loaded ? "loaded" : "idle"}
          </dd>
        </div>
        <div>
          <dt>TIER 2</dt>
          <dd>
            {snapshot.model.tier2_model} · {snapshot.model.tier2_loaded ? "loaded" : "unloaded"}
          </dd>
        </div>
      </dl>
      <p className="banner">
        Models stay in {snapshot.model.models_dir}. 403 does not download, phone home, or load
        remote fonts.
      </p>
    </section>
  );
}
