import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = join(__dirname, "..", "..");
const SCAN_DIRS = ["src", "index.html"];
const REMOTE =
  /https?:\/\/(?!127\.0\.0\.1|localhost|ipc\.localhost|schema\.tauri\.app|www\.w3\.org\/|react\.dev\/errors\/)/i;

function walk(path: string, files: string[] = []): string[] {
  const stats = statSync(path);
  if (stats.isFile()) {
    files.push(path);
    return files;
  }
  for (const entry of readdirSync(path)) {
    if (entry === "tests") continue;
    walk(join(path, entry), files);
  }
  return files;
}

describe("offline frontend", () => {
  it("contains no remote http(s) URLs in app source", () => {
    const files = SCAN_DIRS.flatMap((entry) => walk(join(ROOT, entry)));
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (REMOTE.test(text)) {
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("keeps a strict default-src self CSP in index.html", () => {
    const html = readFileSync(join(ROOT, "index.html"), "utf8");
    expect(html).toContain("default-src 'self'");
    expect(html).not.toMatch(/fonts\.googleapis|cdn\.|unpkg|jsdelivr/i);
  });

  it("keeps the production bundle free of remote URLs", () => {
    const dist = join(ROOT, "dist");
    try {
      statSync(dist);
    } catch {
      return;
    }
    const files = walk(dist);
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (REMOTE.test(text)) {
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });
});
