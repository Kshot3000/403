"use strict";

const samples = [
  {
    id: "403-001", title: "Unexpected child process", priority: "Review first",
    summary: "A document viewer started a command interpreter. The parent-child relationship is the reason this sample was queued; it is not proof of malicious activity.",
    lineage: ["explorer.exe", "document-viewer.exe", "command-interpreter.exe"],
    signals: ["A document viewer created a child process.", "No later execution details are included in this sample."],
    next: "Check whether the document and its source were expected. Keep the finding open if you cannot explain the activity."
  },
  {
    id: "403-002", title: "Unrecognized publisher", priority: "Review",
    summary: "A helper application appeared without publisher information in this sample. Missing publisher information is not a verdict.",
    lineage: ["explorer.exe", "installer-preview.exe", "helper-preview.exe"],
    signals: ["The helper had no publisher information in the sample.", "Its parent process was an installer."],
    next: "Confirm who supplied the installer before trusting the helper."
  },
  {
    id: "403-003", title: "Familiar system update", priority: "Context only",
    summary: "This example shows routine-looking maintenance that was retained for comparison with more uncertain events.",
    lineage: ["service-host-preview.exe", "known-updater.exe"],
    signals: ["The updater’s sample publisher matched its recorded baseline.", "No further signals are included."],
    next: "If this fits expected maintenance, mark the sample reviewed. No containment is suggested."
  }
];

const element = (id) => document.getElementById(id);
const filter = element("filter");
const queue = element("queue");
const title = element("detail-title");
const review = element("review");
const reviewed = new Set();
let selected = samples[0].id;

function visibleSamples() {
  if (filter.value === "open") return samples.filter((entry) => !reviewed.has(entry.id));
  if (filter.value === "reviewed") return samples.filter((entry) => reviewed.has(entry.id));
  return samples;
}

function setItems(id, items) {
  element(id).replaceChildren(...items.map((label) => {
    const item = document.createElement("li");
    item.textContent = label;
    return item;
  }));
}

function render() {
  const visible = visibleSamples();
  if (!visible.some((item) => item.id === selected)) selected = visible[0]?.id ?? null;
  const current = visible.find((item) => item.id === selected);
  queue.replaceChildren(...visible.map((entry) => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    const name = document.createElement("strong");
    const meta = document.createElement("small");
    button.type = "button";
    button.className = "incident";
    if (entry.id === selected) button.setAttribute("aria-current", "true");
    name.textContent = entry.title;
    meta.textContent = `${entry.id} · ${reviewed.has(entry.id) ? "Reviewed" : entry.priority}`;
    button.append(name, meta);
    button.addEventListener("click", () => {
      selected = entry.id;
      render();
      title.focus();
    });
    item.append(button);
    return item;
  }));
  element("remaining").textContent = `${samples.length - reviewed.size} of ${samples.length}`;
  element("queue-empty").hidden = visible.length !== 0;
  element("detail-empty").hidden = Boolean(current);
  element("detail-body").hidden = !current;
  const severity = element("severity");
  severity.hidden = !current;
  title.textContent = current?.title ?? "No incident selected";
  if (!current) return;
  severity.textContent = current.priority;
  element("summary").textContent = current.summary;
  setItems("lineage", current.lineage);
  setItems("signals", current.signals);
  element("recommendation").textContent = current.next;
  review.textContent = reviewed.has(current.id) ? "Reopen for review" : "Mark reviewed";
}

filter.addEventListener("change", () => {
  render();
  element("announcement").textContent = `${visibleSamples().length} incidents shown.`;
});

review.addEventListener("click", () => {
  const incident = samples.find((entry) => entry.id === selected);
  if (!incident) return;
  const wasReviewed = reviewed.delete(incident.id);
  if (!wasReviewed) reviewed.add(incident.id);
  render();
  if (selected !== incident.id) title.focus();
  element("announcement").textContent = `${incident.title} ${wasReviewed ? "reopened for review" : "marked reviewed"}.`;
});

filter.value = "all";
render();
