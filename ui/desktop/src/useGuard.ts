import { useEffect, useRef, useState } from "react";
import { guardCommand } from "./ipc/bridge";
import type { GuardAsk, GuardView } from "./state/guard";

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

