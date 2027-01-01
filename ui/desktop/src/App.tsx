import { useEffect, useRef, useState } from "react";
import { Backdrop } from "./Backdrop";
import { Mark } from "./Icons";
import {
  getSnapshot,
  setAssessmentsHidden,
  minimizeToTray,
  removeFirewallRule,
  restoreQuarantine,
  resumeProcess,
  rollbackContainment,
} from "./ipc/bridge";
import { formatRollbackBanner, RollbackRejectedError } from "./ipc/errors";
import type { ContainmentLedgerRecord, DesktopSnapshot, IpcRollbackError } from "./ipc/types";
import { Alerts } from "./pages/Alerts";
import { Guard } from "./pages/Guard";
import { Quarantine } from "./pages/Quarantine";
import { Settings } from "./pages/Settings";
import { YourAi } from "./pages/YourAi";
import { saveMotion, savedMotion, useScene } from "./scene";
import { rollbackCommandFor, undoneText } from "./state/containment";
import {
  disconnectedBannerText,
  disconnectedBannerTitle,
  disconnectedDetail,
  isServiceDisconnected,
  RETRY_CONNECTION_LABEL,
  SNAPSHOT_POLL_MS,
} from "./state/connection";
import { isOpen, needsYou, shield } from "./state/guard";
import { useGuard } from "./useGuard";

const NOTICE_MS = 6000;
const TABS = [
  ["guard", "Guard"],
  ["alerts", "Alerts"],
  ["quarantine", "Quarantine"],
  ["ai", "Your AI"],
  ["settings", "Settings"],
] as const;
type Tab = (typeof TABS)[number][0];

export default function App() {
  const [tab, setTab] = useState<Tab>("guard");
  const [snapshot, setSnapshot] = useState<DesktopSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rollbackError, setRollbackError] = useState<IpcRollbackError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [motion, setMotion] = useState(savedMotion);
  const guard = useGuard();
  const waiting = guard.view?.guard?.cases.filter(needsYou).length ?? 0;

  // Older polls and rollback replies can arrive after a privacy change.
  // Only snapshots from the current visibility setting may replace it.
  // Odd versions mean the native preference change is still pending.
  const visibilityVersion = useRef(0);
  const [visibilityError, setVisibilityError] = useState(false);
  const [savingVisibility, setSavingVisibility] = useState(false);

  async function changeVisibility(hidden: boolean) {
    if (visibilityVersion.current % 2) return;
    visibilityVersion.current++;
    setSavingVisibility(true);
    try {
      setSnapshot(await setAssessmentsHidden(hidden));
      setVisibilityError(false);
    } catch {
      setVisibilityError(true);
    } finally {
      visibilityVersion.current++;
      setSavingVisibility(false);
    }
  }

  async function refresh() {
    const version = visibilityVersion.current;
    if (version % 2) return;
    try {
      const next = await getSnapshot();
      if (version !== visibilityVersion.current) return;
      setSnapshot(next);
      setError(null);
    } catch {
      if (version !== visibilityVersion.current) return;
      setSnapshot(null);
      setError("403 couldn't read its status. It keeps trying.");
    }
  }

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), NOTICE_MS);
    return () => window.clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, SNAPSHOT_POLL_MS);
    return () => window.clearInterval(timer);
  }, []);

  async function run(
    action: () => Promise<{ snapshot?: DesktopSnapshot } | DesktopSnapshot>,
    done: string | null = null,
  ) {
    const version = visibilityVersion.current;
    try {
      const result = await action();
      const current = version === visibilityVersion.current && version % 2 === 0;
      if ("snapshot" in result && result.snapshot) {
        if (current) setSnapshot(result.snapshot);
      } else {
        if (current) setSnapshot(result as DesktopSnapshot);
      }
      setNotice(done);
      setError(null);
      setRollbackError(null);
    } catch (err) {
      if (err instanceof RollbackRejectedError) {
        setNotice(null);
        setRollbackError(err.toIpcError());
        setError(null);
        return;
      }
      setRollbackError(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  function rollbackAction(action: ContainmentLedgerRecord) {
    const command = rollbackCommandFor(action);
    if (command === "resume_process") {
      return run(() => resumeProcess(action.action_id), undoneText(action));
    }
    if (command === "remove_firewall_rule") {
      return run(() => removeFirewallRule(action.action_id), undoneText(action));
    }
    if (command === "restore_quarantine") {
      return run(() => restoreQuarantine(action.action_id), undoneText(action));
    }
    if (command === "rollback_containment") {
      return run(() => rollbackContainment(action.action_id), undoneText(action));
    }
    return Promise.resolve();
  }

  const offline = isServiceDisconnected(snapshot);
  const cases = guard.view?.guard?.cases ?? [];
  // A program that waits for an answer stays in reach, whatever else is wrong.
  const down = offline && tab !== "ai" && tab !== "settings" && !(tab === "guard" && cases.some((item) => needsYou(item) || isOpen(item)));
  const status = offline
    ? { tone: "warn", text: "Not connected" }
    : waiting > 0
      ? { tone: "cold", text: waiting === 1 ? "1 needs you" : `${waiting} need you` }
      : cases.some(isOpen)
      ? { tone: "cold", text: "Checking a program" }
      : guard.view
        ? { on: { tone: "on", text: "On guard" }, off: { tone: "off", text: "AI guard off" }, warn: { tone: "warn", text: "Needs attention" } }[shield(guard.view).tone]
        : { tone: "off", text: "Loading" };

  function go(next: Tab) {
    setTab(next);
    document.documentElement.scrollTop = 0;
  }

  return (
    <div className="app">
      <Backdrop motion={motion} />
      <header className="app-header">
        <div className="brand"><Mark />403</div>
        <nav className="tabs" aria-label="Pages">
          {TABS.map(([id, label]) => (
            <button key={id} type="button" aria-current={tab === id ? "page" : undefined} onClick={() => go(id)}>{label}</button>
          ))}
        </nav>
        <button className={`pill ${status.tone}`} type="button" onClick={() => go("guard")}>{status.text}</button>
      </header>

      <main>
        <div className="notices">
          {rollbackError && <p className="error" role="alert">{formatRollbackBanner(rollbackError)}</p>}
          {visibilityError && (
            <p className="error" role="alert">
              403 couldn't confirm whether AI assessments are hidden. Try again in Settings before you share your screen.
            </p>
          )}
          {error && <p className="error" role="alert">{error}</p>}
          {notice && <p className="notice" role="status">{notice}</p>}
          {tab !== "guard" && waiting > 0 && (
            <p className="needs-you" role="alert">
              The AI guard stopped something that needs you.{" "}
              <button className="btn cold small" type="button" onClick={() => go("guard")}>Look at it</button>
            </p>
          )}
        </div>

        {down ? <Down snapshot={snapshot!} retry={() => void refresh()} /> : (
          <>
            {tab === "guard" && (
              <Guard {...guard} alerts={snapshot?.connected ? snapshot.alert_count : null}
                openAi={() => go("ai")} openAlerts={() => go("alerts")} />
            )}
            {tab === "alerts" && snapshot && (
              <Alerts snapshot={snapshot} hideAssessments={savingVisibility || !!snapshot.assessments_hidden}
                onRollback={(action) => void rollbackAction(action)} />
            )}
            {tab === "quarantine" && snapshot && (
              <Quarantine snapshot={snapshot} onRestore={(action) => void rollbackAction(action)} />
            )}
            {tab === "ai" && <YourAi {...guard} />}
            {tab === "settings" && snapshot && (
              <Settings snapshot={snapshot} guard={guard.view} saving={savingVisibility}
                onHide={(hidden) => void changeVisibility(hidden)} onTray={() => void run(() => minimizeToTray())}
                motion={motion} onMotion={(next) => {
                  saveMotion(next);
                  setMotion(next);
                }} />
            )}
          </>
        )}
      </main>
    </div>
  );
}

function Down({ snapshot, retry }: { snapshot: DesktopSnapshot; retry: () => void }) {
  useScene("guard", "resting");
  return (
    <section className="page hero warn" role="alert">
      <h1>{disconnectedBannerTitle()}</h1>
      <p className="lead">{disconnectedBannerText()}</p>
      <div className="actions">
        <button className="btn primary" type="button" onClick={retry}>{RETRY_CONNECTION_LABEL}</button>
      </div>
      <p className="meta">{disconnectedDetail(snapshot)}</p>
    </section>
  );
}
