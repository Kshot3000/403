"use strict";

const headerBytes = 24;
const element = (id) => document.getElementById(id);
const fileInput = element("file");
const clearButton = element("clear");
const message = element("message");
const details = element("details");
const num = new Intl.NumberFormat();
let revision = 0;

async function inspect(file) {
  if (file.size < headerBytes) throw new Error("This file is too short for a GGUF header.");
  const bytes = new DataView(await file.slice(0, headerBytes).arrayBuffer());
  if (bytes.getUint32(0, false) !== 0x47475546) {
    throw new Error("GGUF header not found. Choose a local GGUF file.");
  }
  const version = bytes.getUint32(4, true);
  if (version !== 3) {
    throw new Error("This preview checks little-endian GGUF version 3 only.");
  }
  const tensors = bytes.getBigUint64(8, true);
  if (file.size === headerBytes || tensors === 0n) {
    throw new Error("This file has no declared model tensors or ends at the header.");
  }
  return {version, tensors};
}

function reset() {
  revision += 1;
  fileInput.value = "";
  clearButton.disabled = true;
  details.hidden = true;
  message.textContent = "No file selected.";
  for (const id of ["name", "size", "version", "tensors"]) element(id).textContent = "";
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  if (!file) {
    reset();
    return;
  }
  const run = ++revision;
  clearButton.disabled = false;
  details.hidden = true;
  message.textContent = "Reading the local header.";
  try {
    const {version, tensors} = await inspect(file);
    if (run !== revision) return;
    element("name").textContent = file.name;
    element("size").textContent = `${num.format(file.size)} bytes`;
    element("version").textContent = String(version);
    element("tensors").textContent = num.format(tensors);
    details.hidden = false;
    message.textContent = "GGUF v3 header recognized. Model not verified or loaded.";
  } catch (error) {
    if (run === revision) message.textContent = error instanceof Error ? error.message : "Could not read this file.";
  }
});

clearButton.addEventListener("click", () => {
  reset();
  fileInput.focus();
});

window.addEventListener("pageshow", reset);
