import { useEffect, useRef, useState } from "react";
import { ChatModelSettings } from "./AlertChat";
import { guardCommand, guardTest } from "./ipc/bridge";
import {
  headline,
  isOpen,
  needsYou,
  outcome,
  PROVIDERS,
  providerInfo,
  ruleText,
  shield,
  troubleText,
  type Exam,
  type Fact,
  type GuardAsk,
  type GuardCase,
  type GuardView,
  type LearnedRule,
  type Provider,
  type Trouble,
} from "./state/guard";

const POLL_MS = 1500;

export type SendGuard = (ask: GuardAsk) => Promise<boolean>;

/** Reads the AI guard's state for the whole window. */
export function useGuard() {
  const [view, setView] = useState<GuardView | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const alive = useRef(true);
  // A slow poll must not undo what a newer answer already showed.
  const newest = useRef(0);

  async function send(ask: GuardAsk): Promise<boolean> {
    const mine = ++newest.current;
    try {
      const next = await guardCommand(ask);
      if (alive.current && mine === newest.current) setView(next);
      if (alive.current && ask.action !== "status") setProblem(null);
      return true;
    } catch (error) {
      if (alive.current && ask.action !== "status") {
        setProblem(error instanceof Error ? error.message : String(error));
      }
      return false;
    }
  }

  useEffect(() => {
    alive.current = true;
    void send({ action: "status" });
    const timer = window.setInterval(() => void send({ action: "status" }), POLL_MS);
    return () => {
      alive.current = false;
      window.clearInterval(timer);
    };
  }, []);

  return { view, problem, send };
}

function clock(utc: string): string {
  const at = new Date(utc);
  if (Number.isNaN(at.getTime())) return "";
  const today = at.toDateString() === new Date().toDateString();
  return at.toLocaleString([], today
    ? { hour: "numeric", minute: "2-digit" }
    : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

export function AiGuard({ view, problem, send }: ReturnType<typeof useGuard>) {
  const [changing, setChanging] = useState(false);
  // A failed test stays in view until the person closes it.
  const [closed, setClosed] = useState(false);
  const testing = !!view?.exam?.running;
  useEffect(() => {
    if (testing) setClosed(false);
  }, [testing]);
  if (!view) return <p className="meta" role="status">Loading…</p>;

  const cases = view.guard?.cases ?? [];
  const failed = !!view.exam && !view.exam.passed && !closed;
  const setup = !view.choice || changing || testing || failed;
  function close() {
    setChanging(false);
    setClosed(true);
  }
  return (
    <>
      {view.guard && <ShieldPanel view={view} send={send} />}
      {problem && <p className="error" role="alert">{problem}</p>}
      {cases.filter(needsYou).map((item) => <Finding key={item.id} item={item} send={send} />)}
      {cases.filter(isOpen).map((item) => <Finding key={item.id} item={item} send={send} />)}
      {setup ? (
        <Setup view={view} send={send} onClose={view.choice && !testing ? close : undefined} />
      ) : (
        <Options view={view} send={send} onChange={() => setChanging(true)} />
      )}
      {view.guard && <Rules rules={view.guard.rules} starts={view.guard.recorded_starts} send={send} />}
      <History cases={cases.filter((item) => !needsYou(item) && !isOpen(item))} send={send} />
    </>
  );
}

function ShieldPanel({ view, send }: { view: GuardView; send: SendGuard }) {
  const { tone, title, text } = shield(view);
  const settings = view.guard?.settings;
  return (
    <section className={`panel shield ${tone}`} aria-label="AI guard">
      <div>
        <h1>{title}</h1>
        <p>{text}</p>
        {view.choice && <p className="meta">Model: {view.choice.model}</p>}
      </div>
      {settings && view.choice && (
        <button className={settings.enabled ? "ghost" : "primary"} type="button"
          onClick={() => void send({ action: "set", enabled: !settings.enabled, hold: settings.hold })}>
          {settings.enabled ? "Turn off" : "Turn on"}
        </button>
      )}
    </section>
  );
}

function Finding({ item, send }: { item: GuardCase; send: SendGuard }) {
  const verdict = item.verdict;
  const open = isOpen(item);
  const steps = item.steps ?? [];
  return (
    <article className={`panel finding ${open ? "open" : item.state}`} aria-label={`Case ${item.id}`}>
      <p className="stamp">
        <span role="status">{outcome(item)}</span>
        <time dateTime={item.opened_utc}>{clock(item.opened_utc)}</time>
      </p>
      <h2>{headline(item)}</h2>
      {verdict && <p>{verdict.explanation}</p>}
      {item.failure && !verdict && item.investigator && (
        <p>{troubleText({ failure: item.failure }, providerName(item))} You can try again or decide yourself.</p>
      )}
      {item.locked && item.frozen && (
        <p className="meta">403's ransomware rule stopped it. The AI can't release it, only you can.</p>
      )}
      <Program item={item} />
      {verdict && <Facts title={`What ${providerName(item)} based this on`} facts={item.facts ?? []} />}
      {open ? (
        <ol className="steps" aria-live="polite">
          {steps.map((step, index) => <li key={index}>{step.text}</li>)}
          <li className="now">{item.state === "waiting" ? "Waiting for the AI" : "Investigating"}</li>
        </ol>
      ) : (
        <Details item={item} />
      )}
      <Decide item={item} send={send} />
      {verdict && (
        <p className="meta">
          {providerName(item)} is {verdict.confidence}% sure. An AI can be wrong, so look at the facts before you decide.
        </p>
      )}
    </article>
  );
}

function providerName(item: GuardCase): string {
  const known = PROVIDERS.find((provider) => provider.id === item.investigator?.provider);
  return known?.name ?? "The AI";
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

function Decide({ item, send }: { item: GuardCase; send: SendGuard }) {
  const [busy, setBusy] = useState(false);
  async function decide(decision: "allow" | "remove" | "check_again") {
    setBusy(true);
    await send({ action: "decide", id: item.id, decision });
    setBusy(false);
  }
  const done = item.state === "allowed" || item.state === "removed";
  // Windows needs its own programs, so 403 never quarantines those.
  const partOfWindows = /^[a-z]:\\windows\\/i.test(item.program_path);
  const remove = item.ended ? "Quarantine its file" : partOfWindows ? "End it" : "End it and quarantine its file";
  return (
    <div className="actions">
      {!done && item.state !== "harmless" && !(item.ended && (item.quarantined || partOfWindows)) && (
        <button className="primary" type="button" disabled={busy} onClick={() => void decide("remove")}>{remove}</button>
      )}
      {!done && item.state !== "harmless" && (
        <button className="ghost" type="button" disabled={busy} onClick={() => void decide("allow")}>
          {item.quarantined ? "It's safe, put its file back" : item.frozen ? "It's safe, let it run" : "It's safe"}
        </button>
      )}
      {!isOpen(item) && !done && (
        <button className="ghost" type="button" disabled={busy} onClick={() => void decide("check_again")}>
          Have the AI check again
        </button>
      )}
    </div>
  );
}

function Setup({ view, send, onClose }: { view: GuardView; send: SendGuard; onClose?: () => void }) {
  const [provider, setProvider] = useState<Provider | null>(view.exam?.choice.provider ?? view.choice?.provider ?? null);
  return (
    <section className="panel setup" aria-label="Choose an AI">
      <h2>Choose the AI that investigates for you</h2>
      <ol className="how">
        <li><strong>403 freezes</strong> a program that looks like an attack.</li>
        <li><strong>The AI investigates</strong> what it did, what started it and what is in its file.</li>
        <li><strong>403 acts.</strong> Harmless programs go on. Harmful ones stay stopped, and 403 learns to stop them at the start.</li>
      </ol>
      <div className="providers" role="radiogroup" aria-label="AI">
        {PROVIDERS.map((info) => (
          <button key={info.id} type="button" role="radio" aria-checked={provider === info.id}
            disabled={view.exam?.running} onClick={() => setProvider(info.id)}>
            <strong>{info.name}</strong>
            <span>{info.by}</span>
            <small>{info.hosted ? "Online, needs an API key" : "Stays on this PC"}</small>
          </button>
        ))}
      </div>
      {provider && <Connect key={provider} provider={provider} view={view} send={send} />}
      {view.exam && view.exam.choice.provider === provider && <ExamResult exam={view.exam} />}
      {onClose && (
        <div className="actions"><button className="ghost" type="button" onClick={onClose}>Close</button></div>
      )}
    </section>
  );
}

function Connect({ provider, view, send }: { provider: Provider; view: GuardView; send: SendGuard }) {
  const info = providerInfo(provider);
  const saved = view.saved_keys.includes(provider);
  const current = view.choice?.provider === provider ? view.choice.model : "";
  const [key, setKey] = useState("");
  const [model, setModel] = useState(current || info.model);
  const [models, setModels] = useState<string[] | null>(null);
  const [trouble, setTrouble] = useState<string | null>(null);
  const testing = !!view.exam?.running;
  const hasKey = !info.hosted || saved || !!key.trim();

  async function list() {
    try {
      const answer = await guardCommand<{ models?: string[]; trouble?: Trouble }>({
        action: "models", provider, ...(key.trim() && { key: key.trim() }),
      });
      if (answer.trouble) {
        setTrouble(sentence(answer.trouble, info.name));
        return;
      }
      const found = answer.models ?? [];
      setModels(found);
      setTrouble(found.length ? null : `No model was found in ${info.name}.`);
      if (!found.includes(model)) setModel(found[0] ?? "");
    } catch (error) {
      setTrouble(error instanceof Error ? error.message : String(error));
    }
  }

  // A model on this PC needs no key, so its list can be shown right away.
  useEffect(() => {
    if (provider === "ollama" || provider === "lm_studio") void list();
  }, []);

  async function use() {
    if (await send({ action: "use", provider, model, ...(key.trim() && { key: key.trim() }) })) setKey("");
  }

  return (
    <form className="connect" onSubmit={(event) => {
      event.preventDefault();
      void use();
    }}>
      <p>{info.help}</p>
      {info.hosted && (
        <>
          <label>
            {info.name} API key
            <input type="password" autoComplete="off" spellCheck={false} value={key} disabled={testing}
              placeholder={saved ? "Saved. Paste a new one to replace it" : "Paste it here"}
              onChange={(event) => setKey(event.currentTarget.value)} />
          </label>
          <p className="meta">
            For each suspicious program, 403 sends {info.name} its command, details of its file, what started it and
            what it did. It never sends your documents. 403 takes out your account name, your PC's name and the passwords
            it recognizes. {info.note} {info.by} charges your account for each check, and 403 makes at most 20 an hour.
            The key is kept in Windows Credential Manager.
          </p>
        </>
      )}
      {provider === "built_in" && <ChatModelSettings />}
      {provider !== "built_in" && (
        <p className="model">
          {models?.length ? (
            <label>
              Model
              <select value={model} disabled={testing} onChange={(event) => setModel(event.currentTarget.value)}>
                {models.map((name) => <option key={name}>{name}</option>)}
              </select>
            </label>
          ) : (
            <>
              {model && <span>Model: {model}</span>}
              <button className="ghost" type="button" disabled={!hasKey || testing} onClick={() => void list()}>
                {info.hosted ? "Choose another model" : "Look for models"}
              </button>
            </>
          )}
        </p>
      )}
      {trouble && <p className="error" role="alert">{trouble}</p>}
      <div className="actions">
        <button className="primary" type="submit" disabled={testing || !model || !hasKey}>
          {testing ? "Testing…" : `Test ${info.name} and turn it on`}
        </button>
        {saved && (
          <button className="ghost" type="button" disabled={testing}
            onClick={() => void send({ action: "forget_key", provider })}>Delete the saved key</button>
        )}
      </div>
    </form>
  );
}

function sentence(trouble: Trouble, name: string): string {
  return trouble.detail ? `${troubleText(trouble, name)} It said: ${trouble.detail}` : troubleText(trouble, name);
}

/** A model has to spot a made-up attack, and leave a normal program alone. */
function ExamResult({ exam }: { exam: Exam }) {
  const name = providerInfo(exam.choice.provider).name;
  const wrong = exam.answers.some((answer) => !answer.right);
  return (
    <section className="exam" aria-label="Test of the AI" aria-live="polite">
      <h3>{exam.running ? `Testing ${exam.choice.model} on two practice cases` : "Practice cases"}</h3>
      <ul>
        {exam.answers.map((answer) => (
          <li key={answer.title} className={answer.right ? "right" : "wrong"}>
            <strong>{answer.title}</strong>: {answer.right ? "right" : "wrong"} after {answer.seconds} seconds.{" "}
            <bdi>{answer.verdict.headline}</bdi>
          </li>
        ))}
        {exam.running && <li>{exam.answers.length ? "Now a normal program…" : "First an attack…"}</li>}
      </ul>
      {exam.trouble && <p className="error" role="alert">{sentence(exam.trouble, name)}</p>}
      {!exam.running && !exam.trouble && wrong && (
        <p className="error" role="alert">
          {exam.choice.model} got a practice case wrong, so 403 won't rely on it. Choose a stronger model.
        </p>
      )}
    </section>
  );
}

function Options({ view, send, onChange }: { view: GuardView; send: SendGuard; onChange: () => void }) {
  const [test, setTest] = useState<string | null>(null);
  const settings = view.guard?.settings;
  async function run() {
    try {
      await guardTest();
      setTest("The test is running. It should show up here within a few seconds.");
    } catch (error) {
      setTest(error instanceof Error ? error.message : String(error));
    }
  }
  return (
    <section className="panel" aria-label="AI guard options">
      <h2>Options</h2>
      {settings && (
        <label className="check">
          <input type="checkbox" checked={settings.hold}
            onChange={(event) => void send({ action: "set", enabled: settings.enabled, hold: event.currentTarget.checked })} />
          <span>
            Freeze a program that looks like an attack while the AI checks it
            <small>For three minutes at most. If the AI doesn't answer, the program goes on and 403 warns you.</small>
          </span>
        </label>
      )}
      <div className="actions">
        <button className="primary" type="button" disabled={!view.guard?.ready} onClick={() => void run()}>
          Run a safe test
        </button>
        <button className="ghost" type="button" onClick={onChange}>Change the AI</button>
      </div>
      <p className="meta">
        {test ?? "The test starts a harmless program that prints a command ransomware uses. It changes nothing, so you can watch 403 freeze it and the AI investigate. A strong model notices that the command is only printed. A small one may call it harmful, and then you can end it."}
      </p>
    </section>
  );
}

function Rules({ rules, starts, send }: { rules: readonly LearnedRule[]; starts: number; send: SendGuard }) {
  return (
    <section className="panel" aria-label="Learned rules">
      <h2>What 403 learned on this PC</h2>
      <p className="meta">
        After an attack, the AI can suggest a rule. 403 tests it on the {starts.toLocaleString()} program starts it recorded here,
        and keeps it only if it would have stopped none of them. Rules work at once, without the AI.
      </p>
      {rules.length === 0 && <p>Nothing yet.</p>}
      {rules.map((rule) => (
        <article className="ledger-row" key={rule.id}>
          <p>Stops <bdi>{ruleText(rule)}</bdi></p>
          <p className="meta">
            From {rule.learned_from}, {clock(rule.created_utc)}.{" "}
            {rule.stopped === 0 ? "Not needed since." : `Stopped it ${rule.stopped === 1 ? "once" : `${rule.stopped} times`} since.`}
          </p>
          <div className="actions">
            <button className="ghost" type="button" onClick={() => void send({ action: "forget", rule: rule.id })}>Forget this rule</button>
          </div>
        </article>
      ))}
    </section>
  );
}

function History({ cases, send }: { cases: readonly GuardCase[]; send: SendGuard }) {
  if (cases.length === 0) return null;
  return (
    <section className="panel" aria-label="Earlier cases">
      <h2>Earlier cases</h2>
      {cases.map((item) => (
        <details className="earlier" key={item.id}>
          <summary>
            <span className={`dot ${item.state}`} /> <bdi>{headline(item)}</bdi>
            <small>{outcome(item)} · {clock(item.opened_utc)}</small>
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
