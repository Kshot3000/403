import { useEffect, useState } from "react";
import { guardCommand, guardTest } from "../ipc/bridge";
import { useScene, type Scene } from "../scene";
import {
  headline,
  isOpen,
  needsYou,
  outcome,
  PROVIDERS,
  shield,
  troubleText,
  type Fact,
  type GuardCase,
  type GuardView,
} from "../state/guard";
import { clock } from "../state/time";
import type { SendGuard } from "../useGuard";

const FAREWELL_MS = 2600;

function pictured(item: GuardCase): Scene["mood"] {
  if (item.state === "removed") return "ended";
  if (item.state === "allowed") return "freed";
  if (item.ended || item.quarantined) return "idle";
  return item.frozen ? "frozen" : "alarm";
}

function isCommand(item: GuardCase): boolean {
  return /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|wmic)(\.exe)?$/i.test(item.program);
}

/** Leaves only the file's name of each path. The details below show everything. */
function shortPaths(text: string): string {
  return text.replace(/[a-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)+/gi, "");
}

export function Guard({ view, problem, send, alerts, openAi, openAlerts }: {
  view: GuardView | null;
  problem: string | null;
  send: SendGuard;
  /** `null` while 403's service can't say. */
  alerts: number | null;
  openAi: () => void;
  openAlerts: () => void;
}) {
  const cases = view?.guard?.cases ?? [];
  const current = [...cases.filter(needsYou), ...cases.filter(isOpen)];
  const [picked, setPicked] = useState<number | null>(null);
  // What the person just decided stays in view for a moment.
  const [decided, setDecided] = useState<number | null>(null);
  useEffect(() => {
    if (decided === null) return;
    const timer = window.setTimeout(() => setDecided(null), FAREWELL_MS);
    return () => window.clearTimeout(timer);
  }, [decided]);

  const farewell = cases.find((item) => item.id === decided && (item.state === "allowed" || item.state === "removed"));
  const item = farewell ?? current.find(({ id }) => id === picked) ?? current[0];
  const on = view ? shield(view).tone === "on" : false;
  useScene(item ? "case" : "guard", item ? pictured(item) : on ? "watching" : "resting", item && isCommand(item));

  if (!view) return <p className="meta page" role="status">Loading…</p>;
  const earlier = cases.filter((other) => !needsYou(other) && !isOpen(other));
  const place = item ? current.findIndex(({ id }) => id === item.id) : -1;
  return (
    <div className="page guard">
      {problem && <p className="error" role="alert">{problem}</p>}
      {item ? (
        <>
          {current.length > 1 && !farewell && (
            <div className="pager">
              <button className="round" type="button" aria-label="Previous case"
                onClick={() => setPicked(current[(place + current.length - 1) % current.length]!.id)}>‹</button>
              <span>{place + 1} of {current.length}</span>
              <button className="round" type="button" aria-label="Next case"
                onClick={() => setPicked(current[(place + 1) % current.length]!.id)}>›</button>
            </div>
          )}
          {farewell
            ? <section className="hero" role="status"><h1 className="ice">{outcome(farewell)}</h1><p className="lead"><bdi>{farewell.program}</bdi></p></section>
            : <Case key={item.id} item={item} send={send} onDecided={() => setDecided(item.id)} />}
        </>
      ) : (
        <Calm view={view} send={send} alerts={alerts} openAi={openAi} openAlerts={openAlerts} />
      )}
      <Earlier cases={earlier} send={send} />
    </div>
  );
}

function Calm({ view, send, alerts, openAi, openAlerts }: {
  view: GuardView;
  send: SendGuard;
  alerts: number | null;
  openAi: () => void;
  openAlerts: () => void;
}) {
  const { tone, title, text } = shield(view);
  const settings = view.guard?.settings;
  const [test, setTest] = useState<string | null>(null);
  async function run() {
    try {
      await guardTest();
      setTest("The test is running. 403 should catch it here within a few seconds.");
    } catch (error) {
      setTest(error instanceof Error ? error.message : String(error));
    }
  }
  return (
    <section className={`hero ${tone}`} aria-label="AI guard">
      <h1>{title}</h1>
      <p className="lead">{text}</p>
      <div className="actions">
        {settings && view.choice && !settings.enabled && (
          <button className="btn primary" type="button"
            onClick={() => void send({ action: "set", enabled: true, hold: settings.hold })}>Turn on</button>
        )}
        {view.guard && !view.choice && (
          <button className="btn primary" type="button" onClick={openAi}>Choose your AI</button>
        )}
        {view.guard?.ready && (
          <button className="btn primary" type="button" onClick={() => void run()}>Run a safe test</button>
        )}
        {settings?.enabled && view.choice && (
          <button className="btn" type="button"
            onClick={() => void send({ action: "set", enabled: false, hold: settings.hold })}>Turn off</button>
        )}
      </div>
      {view.guard?.ready && (
        <p className="meta" role="status">
          {test ?? "The test starts a harmless program that prints a command ransomware uses. It changes nothing on your PC."}
        </p>
      )}
      {view.guard && (
        <ul className="figures">
          {alerts !== null && (
            <li><button type="button" onClick={openAlerts}><b>{alerts.toLocaleString()}</b> {alerts === 1 ? "alert" : "alerts"}</button></li>
          )}
          <li><button type="button" onClick={openAi}><b>{view.guard.rules.length.toLocaleString()}</b> {view.guard.rules.length === 1 ? "attack learned" : "attacks learned"}</button></li>
        </ul>
      )}
    </section>
  );
}

function providerName(item: GuardCase): string {
  const known = PROVIDERS.find((provider) => provider.id === item.investigator?.provider);
  return known?.name ?? "The AI";
}

function Case({ item, send, onDecided }: { item: GuardCase; send: SendGuard; onDecided: () => void }) {
  const verdict = item.verdict;
  const open = isOpen(item);
  const title = headline(item);
  const cold = item.frozen && !item.ended;
  const facts = item.facts ?? [];
  return (
    <article className={`case ${cold ? "cold" : "hot"}`} aria-label={`Case ${item.id}`}>
      <div className="first">
        <div className="hero">
          <p className="stamp">
            <span role="status">{outcome(item)}</span>
            <time dateTime={item.opened_utc}>{clock(item.opened_utc)}</time>
          </p>
          <h1 className={title.length > 90 ? "longer" : title.length > 40 ? "long" : undefined}><bdi>{title}</bdi></h1>
          {verdict && <p className="lead">{verdict.explanation}</p>}
          {item.failure && !verdict && item.investigator && (
            <p className="lead">{troubleText({ failure: item.failure }, providerName(item))} You can try again or decide yourself.</p>
          )}
          {item.locked && item.frozen && (
            <p className="meta">403's ransomware rule stopped it. The AI can't release it, only you can.</p>
          )}
          {open && <Steps item={item} />}
          <Decide item={item} send={send} onDecided={onDecided} />
          {verdict && (
            <p className="meta">
              {providerName(item)} is {verdict.confidence}% sure. An AI can be wrong, so look at the facts before you decide.
            </p>
          )}
        </div>
        {verdict && facts.length > 0 && (
          <section className="floating" aria-label={`What ${providerName(item)} based this on`}>
            <dl>
              {facts.slice(0, 4).map((fact) => (
                <div key={fact.id}><dt>{fact.label}</dt><dd title={fact.value}><bdi>{shortPaths(fact.value)}</bdi></dd></div>
              ))}
            </dl>
          </section>
        )}
      </div>
      <section className="glass record" aria-label="The details">
        <h2>The details</h2>
        <Program item={item} />
        {verdict && <Facts title={`What ${providerName(item)} based this on`} facts={facts} />}
        {!open && <Details item={item} />}
      </section>
    </article>
  );
}

function Steps({ item }: { item: GuardCase }) {
  return (
    <ol className="steps" aria-live="polite">
      {(item.steps ?? []).slice(-5).map((step, index) => <li key={index}>{step.text}</li>)}
      <li className="now">{item.state === "waiting" ? "Waiting for the AI" : "Investigating"}</li>
    </ol>
  );
}

function Program({ item }: { item: GuardCase }) {
  return (
    <dl className="program">
      <div><dt>Program</dt><dd><bdi>{item.program_path || item.program}</bdi></dd></div>
      {item.command && <div><dt>Command</dt><dd><bdi>{item.command}</bdi></dd></div>}
      {item.started_by && <div><dt>Started by</dt><dd><bdi>{item.started_by}</bdi></dd></div>}
    </dl>
  );
}

function Facts({ title, facts }: { title: string; facts: readonly Fact[] }) {
  if (facts.length === 0) return null;
  return (
    <section className="facts">
      <h3>{title}</h3>
      <ul>
        {facts.map((fact) => (
          <li key={fact.id}><span>{fact.label}:</span> <bdi>{fact.value}</bdi></li>
        ))}
      </ul>
    </section>
  );
}

/** The whole record of a case, read only when someone opens it. */
function Details({ item }: { item: GuardCase }) {
  const [facts, setFacts] = useState<Fact[] | null>(null);
  async function load() {
    try {
      setFacts((await guardCommand<GuardCase>({ action: "case", id: item.id })).facts ?? []);
    } catch {
      setFacts([]);
    }
  }
  return (
    <details onToggle={(event) => event.currentTarget.open && !facts && void load()}>
      <summary>Everything that happened</summary>
      <ol className="steps">
        {(item.steps ?? []).map((step, index) => (
          <li key={index}>{step.text} <time dateTime={step.at_utc}>{clock(step.at_utc)}</time></li>
        ))}
      </ol>
      {facts && <Facts title="All the evidence that the AI read" facts={facts} />}
    </details>
  );
}

function Decide({ item, send, onDecided }: {
  item: GuardCase;
  send: SendGuard;
  onDecided?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  async function decide(decision: "allow" | "remove" | "check_again") {
    setBusy(true);
    const sent = await send({ action: "decide", id: item.id, decision });
    if (sent && decision !== "check_again") onDecided?.();
    setBusy(false);
  }
  const done = item.state === "allowed" || item.state === "removed";
  // Windows needs its own programs, so 403 never quarantines those.
  const partOfWindows = /^[a-z]:\\windows\\/i.test(item.program_path);
  const remove = item.ended ? "Quarantine its file" : partOfWindows ? "End it" : "End it and quarantine its file";
  return (
    <div className="actions">
      {!done && item.state !== "harmless" && !(item.ended && (item.quarantined || partOfWindows)) && (
        <button className={`btn ${item.frozen ? "cold" : "primary"}`} type="button" disabled={busy} onClick={() => void decide("remove")}>{remove}</button>
      )}
      {!done && item.state !== "harmless" && (
        <button className="btn" type="button" disabled={busy} onClick={() => void decide("allow")}>
          {item.quarantined ? "It's safe, put its file back" : item.frozen ? "It's safe, let it run" : "It's safe"}
        </button>
      )}
      {!isOpen(item) && !done && (
        <button className="btn" type="button" disabled={busy} onClick={() => void decide("check_again")}>
          Have the AI check again
        </button>
      )}
    </div>
  );
}

/** Cases that need nothing from the person. */
function Earlier({ cases, send }: { cases: readonly GuardCase[]; send: SendGuard }) {
  if (cases.length === 0) return null;
  return (
    <section className="glass earlier-cases" aria-label="Earlier cases">
      <h2>Earlier</h2>
      {cases.map((item) => (
        <details className="earlier" key={item.id}>
          <summary>
            <span className={`dot ${item.state}`} />
            <span><bdi>{headline(item)}</bdi><small>{outcome(item)} · {clock(item.opened_utc)}</small></span>
          </summary>
          {item.verdict && <p>{item.verdict.explanation}</p>}
          <Program item={item} />
          <Facts title="What decided it" facts={item.facts ?? []} />
          <Details item={item} />
          <Decide item={item} send={send} />
        </details>
      ))}
    </section>
  );
}
