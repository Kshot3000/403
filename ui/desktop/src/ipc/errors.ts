import type { IpcRollbackError } from "./types";

export class RollbackRejectedError extends Error {
  readonly action_id: string | null;
  readonly code: string;

  constructor(error: IpcRollbackError) {
    super(error.message);
    this.name = "RollbackRejectedError";
    this.action_id = error.action_id;
    this.code = error.code;
  }

  toIpcError(): IpcRollbackError {
    return {
      action_id: this.action_id,
      code: this.code,
      message: this.message,
    };
  }
}

export function parseInvokeError(err: unknown): never {
  const message = err instanceof Error ? err.message : String(err);
  const structured = parseRollbackRejected(message);
  if (structured) {
    throw new RollbackRejectedError(structured);
  }
  throw err instanceof Error ? err : new Error(message);
}

export function parseRollbackRejected(message: string): IpcRollbackError | null {
  const trimmed = message.trim();
  const jsonStart = trimmed.indexOf("{");
  if (jsonStart < 0) {
    return null;
  }
  try {
    const parsed = JSON.parse(trimmed.slice(jsonStart)) as {
      op?: string;
      error?: IpcRollbackError;
    };
    if (
      parsed?.op === "rollback_rejected" &&
      parsed.error &&
      typeof parsed.error.code === "string" &&
      typeof parsed.error.message === "string"
    ) {
      return {
        action_id: parsed.error.action_id ?? null,
        code: parsed.error.code,
        message: parsed.error.message,
      };
    }
  } catch {
    return null;
  }
  return null;
}

export function formatRollbackBanner(error: IpcRollbackError): string {
  if (error.code === "outcome_unknown") {
    return "403 can't tell whether that was undone. Look under Everything 403 did before you try again.";
  }
  if (error.code === "already_rolled_back") return "That was already undone.";
  const target = error.action_id ? `, ${error.action_id}` : "";
  return `403 couldn't undo that: ${error.message} (${error.code}${target})`;
}
