/** Messages of the AI guard. They match `common::guard` and `investigator::worker` in Rust. */

export type Provider = "claude" | "chatgpt" | "muse" | "built_in" | "ollama" | "lm_studio";

export interface Choice {
  provider: Provider;
  model: string;
}

export type CaseState =
  | "waiting"
  | "investigating"
  | "harmful"
  | "needs_you"
  | "harmless"
  | "not_checked"
  | "allowed"
  | "removed"
  | "unknown";

export interface Fact {
  id: string;
  kind: string;
  label: string;
  value: string;
}

export interface Verdict {
  verdict: "benign" | "suspicious" | "malicious";
  confidence: number;
  headline: string;
  explanation: string;
  cited: string[];
}

export type Failure =
  | "unreachable"
  | "key"
  | "limit"
  | "refused"
  | "timed_out"
  | "bad_answer"
  | "other";

export interface GuardCase {
  id: number;
  opened_utc: string;
  trigger: string;
  trigger_summary: string;
  program: string;
  program_path: string;
  command?: string;
  started_by?: string;
  pid: number;
  state: CaseState;
  frozen: boolean;
  ended: boolean;
  quarantined: boolean;
  locked: boolean;
  investigator?: Choice;
  verdict?: Verdict;
  failure?: Failure;
  stopped_by_rule?: number;
  facts?: Fact[];
  steps?: { at_utc: string; text: string }[];
}

export interface LearnedRule {
  id: number;
  case_id: number;
  created_utc: string;
  learned_from: string;
  conditions: {
    file_sha256?: string;
    program?: string;
    parent?: string;
    folder?: string;
    command_contains?: string[];
  };
  tested_starts: number;
  stopped: number;
  last_stopped_utc?: string;
}

export interface Trouble {
  failure: Failure;
  detail?: string;
}

export interface Exam {
  choice: Choice;
  running: boolean;
  passed: boolean;
  answers: { title: string; right: boolean; verdict: Verdict; seconds: number }[];
  trouble: Trouble | null;
}

export interface GuardView {
  /** `null` while 403Service can't be reached. */
  guard: {
    settings: { enabled: boolean; hold: boolean };
    ready: boolean;
    recorded_starts: number;
    cases: GuardCase[];
    rules: LearnedRule[];
  } | null;
  choice: Choice | null;
  /** The chosen model lost its key or its file. */
  missing: boolean;
  saved_keys: Provider[];
  trouble: Trouble | null;
  exam: Exam | null;
}

export type GuardAsk =
  | { action: "status" }
  | { action: "set"; enabled: boolean; hold: boolean }
  | { action: "case"; id: number }
  | { action: "decide"; id: number; decision: "allow" | "remove" | "check_again" }
  | { action: "forget"; rule: number }
  | { action: "models"; provider: Provider; key?: string }
  | { action: "use"; provider: Provider; model: string; key?: string }
  | { action: "forget_key"; provider: Provider };

export interface ProviderInfo {
  id: Provider;
  name: string;
  by: string;
  hosted: boolean;
  /** Used until another one is picked. */
  model: string;
  /** Where to get a key, or how to set it up. */
  help: string;
  note?: string;
}

export const PROVIDERS: readonly ProviderInfo[] = [
  {
    id: "claude",
    name: "Claude",
    by: "Anthropic",
    hosted: true,
    model: "claude-opus-5-6",
    help: "Create an API key at platform.claude.com. A Claude subscription does not include one.",
    note: "Anthropic keeps requests to Claude Opus 5.6 for 30 days.",
  },
  {
    id: "chatgpt",
    name: "ChatGPT",
    by: "OpenAI",
    hosted: true,
    model: "gpt-6.2-sol",
    help: "Create an API key at platform.openai.com. A ChatGPT subscription does not include one.",
    note: "403 asks OpenAI not to store the conversation.",
  },
  {
    id: "muse",
    name: "Muse",
    by: "Meta",
    hosted: true,
    model: "muse-spark-1.3",
    help: "Create an API key at dev.meta.ai.",
    note: "403 asks Meta not to store the conversation.",
  },
  {
    id: "built_in",
    name: "Gemma",
    by: "built into 403",
    hosted: false,
    model: "Gemma 4 E4B",
    help: "Runs inside 403, without the internet. A check can take a few minutes on a slower PC.",
  },
  {
    id: "ollama",
    name: "Ollama",
    by: "your own model",
    hosted: false,
    model: "",
    help: "Start Ollama on this PC and download a model there first.",
  },
  {
    id: "lm_studio",
    name: "LM Studio",
    by: "your own model",
    hosted: false,
    model: "",
    help: "Turn on the local server in LM Studio and load a model with at least 16,000 tokens of context.",
  },
];

export function providerInfo(id: Provider): ProviderInfo {
  return PROVIDERS.find((provider) => provider.id === id)!;
}

export function troubleText({ failure }: Trouble, name: string): string {
  switch (failure) {
    case "unreachable":
      return `${name} can't be reached.`;
    case "key":
      return `${name} did not accept the API key.`;
    case "limit":
      return `Your ${name} account reached a limit or has no credit left.`;
    case "refused":
      return `${name} declined to answer.`;
    case "timed_out":
      return `${name} took too long to answer.`;
    case "bad_answer":
      return `${name} gave an answer that 403 couldn't use.`;
    default:
      return `Something went wrong with ${name}.`;
  }
}

export function needsYou(item: GuardCase): boolean {
  return item.state === "harmful" || item.state === "needs_you";
}

export function isOpen(item: GuardCase): boolean {
  return item.state === "waiting" || item.state === "investigating";
}

/** What happened to the program, in a few words. */
export function outcome(item: GuardCase): string {
  switch (item.state) {
    case "waiting":
      return item.frozen ? "Frozen, waiting for the AI" : "Waiting for the AI";
    case "investigating":
      return item.frozen ? "Frozen while the AI investigates" : "The AI is investigating";
    case "harmful":
      if (item.frozen) return "Stopped: frozen";
      if (item.quarantined) return "Stopped: its file is in quarantine";
      return item.ended ? "Harmful, and it has ended" : "Harmful, and it may still be running";
    case "needs_you":
      return item.frozen ? "Frozen until you decide" : "You decide";
    case "harmless":
      return "Harmless";
    case "not_checked":
      return "Not checked by the AI";
    case "allowed":
      return "You let it run";
    case "removed":
      return item.quarantined ? "Removed, file in quarantine" : "Ended by you";
    default:
      return "Closed";
  }
}

/** A headline for a case without a verdict falls back to what 403 itself saw. */
export function headline(item: GuardCase): string {
  if (item.stopped_by_rule !== undefined && !item.verdict) {
    return `${item.program} matched an attack that 403 has seen on this PC before`;
  }
  return item.verdict?.headline ?? item.trigger_summary;
}

export function ruleText({ conditions }: LearnedRule): string {
  if (conditions.file_sha256) return `the program file with SHA-256 ${conditions.file_sha256.slice(0, 16)}…`;
  const parts = [conditions.program ?? "any program"];
  if (conditions.parent) parts.push(`started by ${conditions.parent}`);
  if (conditions.folder) parts.push(`in ${conditions.folder}`);
  const pieces = conditions.command_contains ?? [];
  if (pieces.length) parts.push(`with ${pieces.map((piece) => `“${piece}”`).join(" and ")} in the command`);
  return parts.join(", ");
}

export interface Shield {
  tone: "on" | "off" | "warn";
  title: string;
  text: string;
}

/** Never says that the AI is on guard unless the service saw it check in. */
export function shield(view: GuardView): Shield {
  if (!view.guard) {
    return {
      tone: "warn",
      title: "403's service isn't running",
      text: "The AI guard needs it to see and stop programs.",
    };
  }
  if (!view.choice) {
    return {
      tone: "off",
      title: "No AI is on guard yet",
      text: "403's rules warn you about threats. With an AI, 403 also investigates and stops them.",
    };
  }
  const name = providerInfo(view.choice.provider).name;
  if (!view.guard.settings.enabled) {
    return { tone: "off", title: "The AI guard is off", text: `${name} is set up and ready to be turned on.` };
  }
  if (view.missing) {
    const what = view.choice.provider === "built_in" ? "model file" : "API key";
    return { tone: "warn", title: `${name} needs its ${what}`, text: "Until then, 403 only warns you." };
  }
  if (!view.guard.ready) {
    return {
      tone: "warn",
      title: `${name} isn't on guard right now`,
      text: `${view.trouble ? `${troubleText(view.trouble, name)} ` : ""}403 tries again every minute. Until then, it only warns you.`,
    };
  }
  return {
    tone: "on",
    title: `${name} is on guard`,
    text: view.guard.settings.hold
      ? "403 freezes a program that looks like an attack, and the AI investigates it on the spot."
      : "The AI investigates suspicious programs. 403 stops the ones that it finds harmful.",
  };
}
