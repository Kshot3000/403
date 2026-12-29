import { useEffect, useRef, useState } from "react";
import { chatCommand } from "./ipc/bridge";
import type { AlertRecord, ChatAction, ChatStatus, ContainmentLedgerRecord } from "./ipc/types";
import {
  buildQuestion,
  chatProblem,
  gigabytes,
  MAX_QUESTION,
  plainAnswer,
  SUGGESTED_QUESTIONS,
} from "./state/chat";

const POLL_MS = 400;

/** Reads the chat state while shown, often enough for the answer to appear as it is written. */
function useChat() {
  const [status, setStatus] = useState<ChatStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const alive = useRef(true);

  async function send(action: ChatAction, question?: { system: string; user: string }) {
    try {
      const next = await chatCommand(action, question);
      if (alive.current) {
        setStatus(next);
        setFailed(false);
      }
      return next;
    } catch {
      if (alive.current) setFailed(true);
      return null;
    }
  }

  useEffect(() => {
    alive.current = true;
    void send("status");
    const timer = window.setInterval(() => void send("status"), POLL_MS);
    return () => {
      alive.current = false;
      window.clearInterval(timer);
    };
  }, []);

  return { status, failed, send };
}

type Send = ReturnType<typeof useChat>["send"];

function ModelSetup({ status, send }: { status: ChatStatus; send: Send }) {
  if (status.phase === "unsupported") {
    return <p className="meta">The chat model can't run on this PC. Alerts and their written explanations work as usual.</p>;
  }
  if (status.phase === "downloading") {
    return (
      <>
        <progress aria-label="Chat model download" max={status.total_bytes} value={status.done_bytes} />
        <p className="meta">
          {gigabytes(status.done_bytes)} of {gigabytes(status.total_bytes)} downloaded. You can leave this page.
        </p>
        <button className="ghost" type="button" onClick={() => void send("stop_download")}>Pause download</button>
      </>
    );
  }
  if (status.phase === "checking") {
    return <p className="meta" role="status">Checking that the file is the right one…</p>;
  }
  return (
    <>
      <p className="meta">
        Asking questions needs a chat model, Gemma 4 E4B by Google. It is a {gigabytes(status.total_bytes)} download
        from huggingface.co and works best on a PC with 16 GB of memory. After that it runs on this PC, and your
        questions never leave it. 403 protects you the same way without it.
      </p>
      <button className="primary" type="button" onClick={() => void send("download")}>
        {status.done_bytes > 0
          ? `Carry on (${gigabytes(status.done_bytes)} of ${gigabytes(status.total_bytes)} done)`
          : `Download ${gigabytes(status.total_bytes)}`}
      </button>
    </>
  );
}

export function AlertChat(props: {
  alert: AlertRecord;
  related: readonly ContainmentLedgerRecord[];
}) {
  const [open, setOpen] = useState(false);
  return (
    <section className="alert-chat" aria-label="Questions about this alert">
      <button className="ghost" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Close questions" : "Ask about this alert"}
      </button>
      {open && <Conversation {...props} />}
    </section>
  );
}

function Conversation({ alert, related }: {
  alert: AlertRecord;
  related: readonly ContainmentLedgerRecord[];
}) {
  const { status, failed, send } = useChat();
  const [text, setText] = useState("");
  // Answers to questions asked under another alert are not shown here.
  const [asked, setAsked] = useState<{ id: number; question: string } | null>(null);

  if (!status) {
    return <p className="meta" role="status">{failed ? "Questions aren't available right now." : "Loading…"}</p>;
  }
  const problem = chatProblem(status);
  const answer = asked && asked.id === status.answer.id ? status.answer : null;

  async function ask(question: string) {
    if (!question.trim() || !status || status.answer.running) return;
    const next = await send("ask", buildQuestion(alert, related, question));
    if (next && next.answer.id !== status.answer.id) {
      setAsked({ id: next.answer.id, question });
      setText("");
    }
  }

  return (
    <div className="conversation">
      {status.phase !== "ready" ? <ModelSetup status={status} send={send} /> : (
        <>
          <div className="actions">
            {SUGGESTED_QUESTIONS.map((question) => (
              <button className="ghost" type="button" key={question} disabled={status.answer.running}
                onClick={() => void ask(question)}>{question}</button>
            ))}
          </div>
          <form onSubmit={(event) => {
            event.preventDefault();
            void ask(text);
          }}>
            <input type="text" aria-label="Your question" placeholder="Or type your own question"
              maxLength={MAX_QUESTION} value={text} onChange={(event) => setText(event.currentTarget.value)} />
            <button className="primary" type="submit" disabled={status.answer.running || !text.trim()}>Ask</button>
          </form>
          {status.answer.running && !answer && (
            <p className="meta">Another question is being answered. Please wait.</p>
          )}
          {answer && asked && (
            <aside className="advisory" aria-label="Chat answer">
              <strong>{asked.question}</strong>
              <p aria-live="polite" aria-busy={answer.running}>
                <bdi>{plainAnswer(answer.text) || (answer.running ? "Thinking. This can take half a minute." : "No answer.")}</bdi>
              </p>
              {answer.running && (
                <button className="ghost" type="button" onClick={() => void send("stop_answer")}>Stop</button>
              )}
              <small>Written by an AI model on this PC. It can be wrong, and it can't change anything 403 does.</small>
            </aside>
          )}
        </>
      )}
      {problem && <p className="error" role="alert">{problem}</p>}
    </div>
  );
}

/** Chat model download and removal, on the Privacy page. */
export function ChatModelSettings() {
  const { status, send } = useChat();
  if (!status) return null;
  const problem = chatProblem(status);
  const partial = status.phase === "missing" && status.done_bytes > 0;
  return (
    <section className="chat-model" aria-label="Chat model">
      <h2>Chat model</h2>
      {status.phase === "ready"
        ? <p className="meta">Installed. It answers questions about alerts on this PC, without the internet.</p>
        : <ModelSetup status={status} send={send} />}
      {(status.phase === "ready" || partial) && (
        <div className="actions">
          <button className="ghost" type="button" disabled={status.answer.running} onClick={() => void send("remove")}>
            Delete it and free {gigabytes(status.done_bytes)}
          </button>
        </div>
      )}
      {problem && <p className="error" role="alert">{problem}</p>}
    </section>
  );
}
