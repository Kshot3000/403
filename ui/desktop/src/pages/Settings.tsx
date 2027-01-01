import { ChatModelSettings } from "../AlertChat";
import type { DesktopSnapshot } from "../ipc/types";
import { ReviewOutcomes } from "../ReviewOutcomes";
import { useScene, type Motion } from "../scene";
import { providerInfo, type GuardView } from "../state/guard";
import { reviewEnabled, reviewSummary, scoringSummary } from "../state/scoring";

export function Settings({ snapshot, guard, saving, onHide, onTray, motion, onMotion }: {
  snapshot: DesktopSnapshot;
  guard: GuardView | null;
  saving: boolean;
  onHide: (hidden: boolean) => void;
  onTray: () => void;
  motion: Motion;
  onMotion: (motion: Motion) => void;
}) {
  useScene("settings", "watching");
  const chosen = guard?.choice && providerInfo(guard.choice.provider);
  const online = chosen?.hosted && guard?.guard?.settings.enabled;
  const reviewing = reviewEnabled(snapshot);
  const trouble = !!snapshot.scoring_health?.last_score_failed || snapshot.review_health?.state === "stopped";
  return (
    <div className="page settings">
      <h1>Settings</h1>
      <div className="columns">
        <section className="glass">
          <h2>Privacy</h2>
          <dl className="facts-list">
            <div>
              <dt>Sent from this PC</dt>
              <dd>{online ? `Evidence about suspicious programs, to ${chosen.name}` : "Nothing"}</dd>
            </div>
          </dl>
          <p className="meta">
            403's rules and detection model work offline. Only the AI guard can send something, and only if you
            chose an online AI for it: the command, file details and actions of a suspicious program. Models on this
            PC send nothing. 403 downloads only the chat model, and only if you ask for it.
          </p>
          {(reviewing || snapshot.assessments_hidden || saving) && (
            <label className="check assessment-preference">
              <input type="checkbox" checked={!!snapshot.assessments_hidden} disabled={saving}
                onChange={(event) => onHide(event.currentTarget.checked)} />
              <span>
                Hide AI assessments for this session
                <small>
                  Hides what the AI says about alerts until you uncheck this or restart the app. Alerts and undo
                  buttons stay. The AI keeps reviewing if it is on.
                </small>
              </span>
            </label>
          )}
        </section>
        <section className="glass">
          <h2>This window</h2>
          <label className="check">
            <input type="checkbox" checked={motion !== "off"}
              onChange={(event) => onMotion(event.currentTarget.checked ? "on" : "off")} />
            <span>
              Moving 3D background
              <small>It stops while you use another window. Without it, 403 shows still pictures.</small>
            </span>
          </label>
          <div className="actions">
            <button className="btn" type="button" onClick={onTray}>Hide to the taskbar corner</button>
          </div>
          <p className="meta">403 keeps working there. Click its icon to open it again.</p>
        </section>
        <section className="glass">
          <h2>403's service</h2>
          <dl className="facts-list">
            <div><dt>Status</dt><dd>{snapshot.connected ? "Running" : "Not connected"}</dd></div>
            <div>
              <dt>Learning what is normal on this PC</dt>
              <dd>{snapshot.learning_mode
                ? `${Math.ceil(snapshot.learning_remaining_secs / 3600)} hours left`
                : snapshot.connected ? "Off" : "Unknown"}</dd>
            </div>
          </dl>
          <details className="technical" open={trouble || undefined}>
            <summary>Technical details</summary>
            <p className={snapshot.scoring_health?.last_score_failed ? "warning" : "meta"} role="status">{scoringSummary(snapshot)}</p>
            {reviewing && (
              <p className={snapshot.review_health?.state === "stopped" ? "warning" : "meta"}>{reviewSummary(snapshot)}</p>
            )}
            <ReviewOutcomes snapshot={snapshot} />
            <dl className="program">
              <div><dt>State</dt><dd>{snapshot.protection_label}</dd></div>
              <div><dt>Service</dt><dd>{snapshot.service_name}</dd></div>
              <div><dt>Connection</dt><dd>{snapshot.pipe_name}</dd></div>
              <div><dt>Quarantine</dt><dd>{snapshot.vault_dir}</dd></div>
            </dl>
          </details>
        </section>
        <section className="glass"><ChatModelSettings /></section>
        <section className="glass">
          <h2>About 403</h2>
          <p>403 is free and open source, under the MIT License.</p>
          <p className="meta">
            It comes as it is, without any warranty. It can miss attacks and can freeze safe programs, so keep
            backups of your important files. The full license is in LICENSE.txt, and the licenses of the libraries it
            uses are in THIRD_PARTY_NOTICES.txt, both in the folder where 403 is installed.
          </p>
        </section>
      </div>
    </div>
  );
}
