"use strict";

(() => {
  const input = document.getElementById("probe-file");
  const output = document.getElementById("probe-result");
  const clear = document.getElementById("probe-clear");
  const maxBytes = 2048;
  const statuses = Object.freeze({
    onnx_loaded: "The probe loaded its local model. This does not show what the service is running.",
    heuristic_only: "Rules-only mode was selected for this probe. No AI model was used.",
    fallback_model_missing: "The probe did not find the model and fell back to rules.",
    fallback_model_unavailable: "The probe could not load the model and fell back to rules."
  });
  let revision = 0;

  function reset() {
    revision += 1;
    input.value = "";
    output.textContent = "No receipt selected. Running model status is unknown.";
    clear.disabled = true;
  }

  input.addEventListener("change", async () => {
    const file = input.files[0];
    if (!file) {
      reset();
      return;
    }
    const attempt = ++revision;
    clear.disabled = false;
    output.textContent = "Reading the local receipt.";
    try {
      if (file.size > maxBytes) throw new Error();
      // PowerShell redirection on some versions writes a Unicode BOM.
      // File.text() reads UTF-8; require the documented UTF-8 receipt.
      const data = JSON.parse(await file.text());
      if (data === null || typeof data !== "object" || Array.isArray(data) ||
          Object.keys(data).length !== 2 || !Object.hasOwn(data, "kind") ||
          !Object.hasOwn(data, "tier1_backend") || data.kind !== "403.tier1-probe.v1" ||
          typeof data.tier1_backend !== "string" || !Object.hasOwn(statuses, data.tier1_backend)) {
        throw new Error();
      }
      if (attempt === revision) output.textContent = statuses[data.tier1_backend];
    } catch {
      if (attempt === revision) output.textContent = "Unrecognized receipt. Running model status is unknown.";
    }
  });

  clear.addEventListener("click", () => {
    reset();
    input.focus();
  });
  window.addEventListener("pageshow", reset);
})();
