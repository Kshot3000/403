# 403 Windows resource receipt

Use this **read-only** sampler after an exact Windows candidate exists. It does not install a service, start a workload, contact a network, read command lines, or change host protections. The script prints JSON so a second reviewer can compare the actual numbers with Kyle's budgets.

From the candidate checkout, fill in the **source commit that built the candidate** and the **operator-verified PIDs** from Task Manager. Use a clean test VM. Example with placeholder IDs:

```powershell
$sha = git rev-parse HEAD
.\testing\Measure-403Resources.ps1 -ProcessId 1234 -Mode Service -Commit $sha -Seconds 300
.\testing\Measure-403Resources.ps1 -ProcessId 2345,3456 -Mode Desktop -Commit $sha -Seconds 60
.\testing\Measure-403Resources.ps1 -ProcessId 2345,3456 -Mode Tray -Commit $sha -Seconds 60
```

## First record which executables are being tested

Use an extracted candidate directory containing the service and desktop binaries at its root. This does not run the installer or either executable:

```powershell
$sha = git rev-parse HEAD  # use the real source SHA recorded by the packaging job
.\testing\Get-403BundleReceipt.ps1 -BundleRoot C:\403-test\candidate -Commit $sha -Architecture x64
```

Keep this JSON with the resource receipt. It records exact file sizes and SHA-256 digests and checks the architecture declared in both [Windows executable headers](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format). It does not prove who built the files, that they match the declared SHA, that signatures are trusted, that the installer works, or even that the executables can launch. Compare the digests with the packaging job's trusted records and do the native smoke run separately. Run `testing/Test-403BundleReceipt.ps1` to exercise the checker against inert local header fixtures.

## Acceptance evidence

- Record Windows edition/build, logical CPUs, RAM, source SHA, packaged artifact identity, and feature state. Report a disconnected UI or collector stub as such.
- Sample the service after warm-up, with Tier 1 enabled and Tier 2 idle. Label idle and ordinary activity runs separately. Use the roadmap's longer run to qualify the release; a 60-second run is a quick check only.
- Sample the desktop while open and again after minimizing to tray. Include any dedicated WebView helpers; identify their PIDs for each run. Shared or short-lived helpers need a separate accounting method; a partial PID set does not qualify.
- The percentages are CPU time divided by elapsed time and available logical CPU count. Memory is the maximum **sampled** sum of working sets, using decimal MB. Shared pages may be counted twice and brief peaks may be missed. Values below a limit are not a release pass by themselves.
- A process that exits or gets replaced invalidates the receipt. Do not substitute another PID mid-run. If a process is unreadable, report the measurement as unavailable.
- This receipt does not verify ETW event coverage, detection rates, Tier 2 memory/VRAM or unload timing, no-egress, installer behavior, or containment.

Run `testing/Test-403ResourceReceipt.ps1` in PowerShell for a sampler smoke test against an ordinary sleeping helper. Those results say nothing about 403 performance.
