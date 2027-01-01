import { useEffect, useState } from "react";
import { ChatModelSettings } from "../AlertChat";
import { guardCommand } from "../ipc/bridge";
import { useScene } from "../scene";
import {
  PROVIDERS,
  providerInfo,
  ruleText,
  troubleText,
  type Exam,
  type GuardView,
  type LearnedRule,
  type Provider,
  type ProviderInfo,
  type Trouble,
} from "../state/guard";
import { clock } from "../state/time";
import type { SendGuard } from "../useGuard";

export function YourAi({ view, problem, send }: { view: GuardView | null; problem: string | null; send: SendGuard }) {
  useScene("ai", "watching");
  const [changing, setChanging] = useState(false);
  // A failed test stays in view until the person closes it.
  const [closed, setClosed] = useState(false);
  const testing = !!view?.exam?.running;
  useEffect(() => {
    if (testing) setClosed(false);
  }, [testing]);
  if (!view) return <p className="meta page" role="status">Loading…</p>;

  const failed = !!view.exam && !view.exam.passed && !closed;
  const setup = !view.choice || changing || testing || failed;
  function close() {
    setChanging(false);
    setClosed(true);
  }
  return (
    <div className="page ai">
      {problem && <p className="error" role="alert">{problem}</p>}
      {setup ? (
        <Setup view={view} send={send} onClose={view.choice && !testing ? close : undefined} />
      ) : (
        <Current view={view} send={send} onChange={() => setChanging(true)} />
      )}
      {view.guard && <Learned rules={view.guard.rules} starts={view.guard.recorded_starts} send={send} />}
    </div>
  );
}

function Current({ view, send, onChange }: { view: GuardView; send: SendGuard; onChange: () => void }) {
  const choice = view.choice!;
  const info = providerInfo(choice.provider);
  const settings = view.guard?.settings;
  return (
    <>
      <section className="hero" aria-label="Your AI">
        <h1>{info.name}</h1>
        <p className="lead">
          {info.hosted
            ? `It investigates online, through your ${info.by} account. 403 sends it details of one suspicious program at a time.`
            : "It investigates on this PC. 403 sends nothing online."}
        </p>
        <p className="meta">Model: <bdi>{choice.model}</bdi></p>
        <div className="actions"><button className="btn primary" type="button" onClick={onChange}>Change the AI</button></div>
      </section>
      {settings && (
        <section className="glass" aria-label="AI guard options">
          <label className="check">
            <input type="checkbox" checked={settings.hold}
              onChange={(event) => void send({ action: "set", enabled: settings.enabled, hold: event.currentTarget.checked })} />
            <span>
              Freeze a program that looks like an attack while the AI checks it
              <small>For three minutes at most. If the AI doesn't answer, the program goes on and 403 warns you.</small>
            </span>
          </label>
        </section>
      )}
    </>
  );
}

function Setup({ view, send, onClose }: { view: GuardView; send: SendGuard; onClose?: () => void }) {
  const [provider, setProvider] = useState<Provider | null>(view.exam?.choice.provider ?? view.choice?.provider ?? null);
  const card = (info: ProviderInfo) => (
    <button key={info.id} type="button" role="radio" aria-checked={provider === info.id}
      disabled={view.exam?.running} onClick={() => setProvider(info.id)}>
      <strong>{info.name}</strong>
      <span>{info.by}</span>
    </button>
  );
  return (
    <section className="setup" aria-label="Choose an AI">
      <div className="hero">
        <h1>Choose your AI</h1>
        <p className="lead">
          403 freezes a program that looks like an attack. The AI you pick investigates what it did. Harmless programs
          go on, harmful ones stay stopped.
        </p>
      </div>
      <div className="providers" role="radiogroup" aria-label="AI">
        <div>
          <p>On this PC</p>
          {PROVIDERS.filter((info) => !info.hosted).map(card)}
        </div>
        <div>
          <p>Online, with your own API key</p>
          {PROVIDERS.filter((info) => info.hosted).map(card)}
        </div>
      </div>
      {provider && (
        <div className="glass">
          <Connect key={provider} provider={provider} view={view} send={send} />
          {view.exam && view.exam.choice.provider === provider && <ExamResult exam={view.exam} />}
        </div>
      )}
      {onClose && (
        <div className="actions"><button className="btn" type="button" onClick={onClose}>Close</button></div>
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
              <button className="btn" type="button" disabled={!hasKey || testing} onClick={() => void list()}>
                {info.hosted ? "Choose another model" : "Look for models"}
              </button>
            </>
          )}
        </p>
      )}
      {trouble && <p className="error" role="alert">{trouble}</p>}
      <div className="actions">
        <button className="btn primary" type="submit" disabled={testing || !model || !hasKey}>
          {testing ? "Testing…" : `Test ${info.name} and turn it on`}
        </button>
        {saved && (
          <button className="btn" type="button" disabled={testing}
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

function Learned({ rules, starts, send }: { rules: readonly LearnedRule[]; starts: number; send: SendGuard }) {
  return (
    <section className="glass" aria-label="Learned rules">
      <h2>What 403 learned on this PC</h2>
      <p className="meta">
        After an attack, the AI can suggest a rule that stops the next one right away, without the AI. 403 keeps a rule
        only if it would have stopped none of the {starts.toLocaleString()} program starts it recorded here.
      </p>
      {rules.length === 0 && <p>Nothing yet.</p>}
      {rules.map((rule) => (
        <article className="row" key={rule.id}>
          <div>
            <p>Stops <bdi>{ruleText(rule)}</bdi></p>
            <p className="meta">
              From {rule.learned_from}, {clock(rule.created_utc)}.{" "}
              {rule.stopped === 0 ? "Not needed since." : `Stopped it ${rule.stopped === 1 ? "once" : `${rule.stopped} times`} since.`}
            </p>
          </div>
          <button className="btn small" type="button" onClick={() => void send({ action: "forget", rule: rule.id })}>Forget this rule</button>
        </article>
      ))}
    </section>
  );
}
