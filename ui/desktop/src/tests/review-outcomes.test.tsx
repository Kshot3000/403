import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { ReviewOutcomes } from "../ReviewOutcomes";
import type { DesktopSnapshot } from "../ipc/types";

type Health = NonNullable<DesktopSnapshot["review_health"]>;
const outcomes = { published: 3, expired: 1, unavailable: 2, rejected: 4, backpressure: 5 };
const render = (patch: Partial<Health>, connected = true) =>
  renderToStaticMarkup(<ReviewOutcomes snapshot={{ connected, review_health: {
    state: "waiting", queued: 0, admission_drops: 6, outcomes, ...patch,
  } }} />);

it("keeps advisory totals separate from admission drops and renders only known fields", () => {
  const extended = { ...outcomes, diagnostic: "private fixture" };
  const html = render({ state: "stopped", outcomes: extended });
  expect(html).toContain("3 advisories produced");
  expect(render({ outcomes: { ...outcomes, published: 1 } })).toContain("1 advisory produced");
  expect(html).toContain("No usable verdict</dt><dd>2");
  expect(html).toContain("Timed out</dt><dd>1");
  expect(html).toContain("Rejected at validation</dt><dd>4");
  expect(html).toContain("results queue was full</dt><dd>5");
  expect(html).not.toContain("private fixture");
  expect(html).not.toContain("<dd>6");
});

it("hides stale, absent, contradictory and unsafe counters", () => {
  expect(render({}, false)).toBe("");
  for (const patch of [{ outcomes: null }, { state: "off" }, { state: "unknown" },
    { state: "stopped", queued: 1 }, { queued: 5 }, { admission_drops: -1 }] as const) {
    expect(render(patch)).toBe("");
  }
  for (const expired of [-1, 0.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    expect(render({ outcomes: { ...outcomes, expired } })).toBe("");
  }
});
