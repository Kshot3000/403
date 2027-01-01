import { act } from "react";
import { createRoot } from "react-dom/client";
import { beforeEach, expect, it, vi } from "vitest";
import App from "../App";
import { GuardMock, guardMock } from "../ipc/guardMock";
import { ruleText, shield, troubleText, type GuardView } from "../state/guard";

beforeEach(() => {
  Object.assign(guardMock, new GuardMock());
});

async function open(check: (page: HTMLElement, press: (label: string) => Promise<void>) => Promise<void>) {
  const page = document.body.appendChild(document.createElement("div"));
  const root = createRoot(page);
  const press = async (label: string) => {
    const button = Array.from(page.querySelectorAll("button")).find((b) => b.textContent?.startsWith(label));
    expect(button, label).toBeDefined();
    await act(async () => button!.click());
  };
  try {
    await act(async () => root.render(<App />));
    await check(page, press);
  } finally {
    await act(async () => root.unmount());
    page.remove();
  }
}

it("shows the verdict with its evidence and passes on the decision", async () => {
  await open(async (page, press) => {
    expect(page.textContent).toContain("A Word document tried to download and run hidden code");
    expect(page.textContent).toContain("first time on this PC");
    expect(page.querySelector(".pill")?.textContent).toBe("1 needs you");
    await press("End it");
    expect(guardMock.asked).toContainEqual({ action: "decide", id: 12, decision: "remove" });
    expect(page.querySelector(".pill")?.textContent).toBe("On guard");
    expect(page.textContent).toContain("Ended by you");
  });
});

it("says on every page that something needs the person", async () => {
  await open(async (page, press) => {
    await press("Settings");
    expect(page.textContent).toContain("The AI guard stopped something that needs you.");
    expect(page.textContent).toContain("Evidence about suspicious programs, to Claude");
    await press("Look at it");
    expect(page.textContent).toContain("A Word document tried to download and run hidden code");
  });
});

it("tells a hosted model's user what is sent, and hands over the key once", async () => {
  guardMock.view.choice = null;
  guardMock.view.saved_keys = [];
  guardMock.view.guard!.cases = [];
  await open(async (page, press) => {
    expect(page.textContent).toContain("No AI is on guard yet");
    await press("Choose your AI");
    await press("ChatGPT");
    expect(page.textContent).toContain("It never sends your documents");
    const submit = page.querySelector<HTMLButtonElement>("button[type=submit]")!;
    expect(submit.disabled).toBe(true);
    const input = page.querySelector<HTMLInputElement>("input[type=password]")!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "sk-0123456789abcdef");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(submit.disabled).toBe(false);
    await act(async () => submit.click());
    expect(guardMock.asked).toContainEqual({
      action: "use", provider: "chatgpt", model: "gpt-6.2-sol", key: "sk-0123456789abcdef",
    });
    expect(input.value).toBe("");
    expect(page.textContent).toContain("Testing gpt-6.2-sol on two practice cases");
    expect(page.textContent).not.toContain("ChatGPT is on guard");
  });
});

it("says why a model was turned down", async () => {
  const verdict = guardMock.view.guard!.cases[0]!.verdict!;
  guardMock.view.exam = {
    choice: { provider: "ollama", model: "tiny:1b" },
    running: false,
    passed: false,
    answers: [{ title: "A Word file", right: false, verdict, seconds: 3 }],
    trouble: null,
  };
  await open(async (page, press) => {
    await press("Your AI");
    expect(page.textContent).toContain("tiny:1b got a practice case wrong, so 403 won't rely on it.");
    await press("Close");
    expect(page.textContent).not.toContain("tiny:1b");
    expect(page.querySelector("h1")?.textContent).toBe("Claude");
  });
});

it("keeps a case in view for a moment after the decision, and never claims one that failed", async () => {
  const attack = guardMock.view.guard!.cases[0]!;
  guardMock.view.guard!.cases.push({ ...structuredClone(attack), id: 13, program: "second.exe", state: "needs_you" });
  await open(async (page, press) => {
    expect(page.querySelector(".pill")?.textContent).toBe("2 need you");
    const answer = vi.spyOn(guardMock, "answer").mockImplementationOnce(() => { throw new Error("403 is busy."); });
    await press("It's safe");
    expect(page.textContent).toContain("403 is busy.");
    expect(page.querySelector(".case")).not.toBeNull();
    answer.mockRestore();
    await press("It's safe");
    expect(page.querySelector("h1")?.textContent).toBe("You let it run");
    expect(page.querySelector(".pill")?.textContent).toBe("1 needs you");
  });
});

it("only claims that the AI is on guard when the service saw it", () => {
  const view = (change: (view: GuardView) => void) => {
    const next = new GuardMock().view;
    change(next);
    return shield(next);
  };
  expect(view(() => {}).tone).toBe("on");
  expect(view((v) => { v.guard!.ready = false; }).tone).toBe("warn");
  expect(view((v) => { v.missing = true; }).title).toContain("needs its API key");
  expect(view((v) => { v.guard!.settings.enabled = false; }).tone).toBe("off");
  expect(view((v) => { v.guard = null; }).tone).toBe("warn");
  const broke = view((v) => { v.guard!.ready = false; v.trouble = { failure: "limit" }; });
  expect(broke.text).toContain(troubleText({ failure: "limit" }, "Claude"));
});

it("puts learned rules in words", () => {
  const [rule] = guardMock.view.guard!.rules;
  expect(ruleText(rule!)).toBe("powershell.exe, started by WINWORD.EXE, with “DownloadString(” in the command");
  expect(ruleText({ ...rule!, conditions: { file_sha256: "ab".repeat(32) } })).toContain("abababababababab…");
});
