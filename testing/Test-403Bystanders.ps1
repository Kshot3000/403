#Requires -Version 5.1
<#
.SYNOPSIS
  Checks that 403 freezes a ransomware simulation, but no unrelated program.

.DESCRIPTION
  Run on a disposable test machine with the MSI installed, from an elevated shell.

  Windows keeps the process number (PID) of a parent that is gone, and gives that
  PID to a new program later. This starts programs whose parents are gone, then
  starts a simulation under the PID of such a parent. It scrambles documents made
  for this test in a private temp folder. Only the simulation may be frozen.
#>
[CmdletBinding()]
param([int]$TimeoutSeconds = 60)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "403Ipc.ps1")
Add-Type @"
using System; using System.Collections.Generic; using System.ComponentModel; using System.Runtime.InteropServices; using System.Text;
public static class Starter403 {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Startup { public int Size; public string A, B, C; public int D, E, F, G, H, I, J, K; public short L, M; public IntPtr N, O, P, Q; }
    [StructLayout(LayoutKind.Sequential)]
    struct Started { public IntPtr Process, Thread; public int Pid, Tid; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string app, StringBuilder command, IntPtr a, IntPtr b, bool inherit, uint flags, IntPtr env, string folder, ref Startup startup, out Started started);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static int Tries;

    // Runs the command to its end without a console. One that it shared with a
    // program it started would keep its PID taken.
    public static int Run(string command) {
        var startup = new Startup(); startup.Size = Marshal.SizeOf(typeof(Startup));
        Started started;
        if (!CreateProcessW(null, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false, 8, IntPtr.Zero, null, ref startup, out started)) throw new Win32Exception();
        WaitForSingleObject(started.Process, 10000);
        CloseHandle(started.Thread); CloseHandle(started.Process);
        return started.Pid;
    }

    // Starts the command until Windows gives it one of these PIDs. The others
    // end before they run anything, but keep their PIDs until the search is over,
    // because Windows would hand out the same few again.
    public static int StartAs(string app, string command, int[] wanted, int seconds) {
        var set = new HashSet<int>(wanted);
        var held = new List<IntPtr>();
        var end = DateTime.UtcNow.AddSeconds(seconds);
        try { while (DateTime.UtcNow < end) {
            var startup = new Startup(); startup.Size = Marshal.SizeOf(typeof(Startup));
            Started started;
            // Suspended, without a window.
            if (!CreateProcessW(app, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false, 0x08000004, IntPtr.Zero, null, ref startup, out started)) throw new Win32Exception();
            Tries++;
            bool hit = set.Contains(started.Pid);
            if (hit) ResumeThread(started.Thread); else TerminateProcess(started.Process, 0);
            CloseHandle(started.Thread);
            held.Add(started.Process);
            if (hit) return started.Pid;
        } } finally { foreach (var process in held) CloseHandle(process); }
        return 0;
    }
}
"@

$system = "$env:SystemRoot\System32"
$work = Join-Path $env:TEMP ("403-bystander-" + [Guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $work | Out-Null
$bystanders = @()
$locker = 0
try {
    $gone = foreach ($n in 1..40) { [Starter403]::Run('cmd.exe /d /c start "" /b ping.exe -n 600 127.0.0.1') }
    $bystanders = @(Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE'" | Where-Object { $_.ParentProcessId -in $gone })
    if ($bystanders.Count -lt 30) { throw "Only $($bystanders.Count) of 40 test programs started" }

    foreach ($n in 1..400) { [IO.File]::WriteAllText("$work\$n.txt", "An ordinary document with ordinary words in it. " * 340) }
    $script = "`$r = New-Object Random; `$b = New-Object byte[] 16384; 1..400 | % { `$p = '$work\' + `$_ + '.txt'; `$r.NextBytes(`$b); `$f = [IO.File]::Open(`$p, 'Open', 'ReadWrite'); `$f.Write(`$b, 0, `$b.Length); `$f.Close(); [IO.File]::Move(`$p, `$p + '.bin') }; Start-Sleep 60"
    $powershell = "$system\WindowsPowerShell\v1.0\powershell.exe"
    $parents = [int[]]@($bystanders | ForEach-Object ParentProcessId)
    $locker = [Starter403]::StartAs($powershell, "`"$powershell`" -NoProfile -Command `"$script`"", $parents, $TimeoutSeconds)
    if (-not $locker) { throw "Windows gave none of $([Starter403]::Tries) programs a reused PID in $TimeoutSeconds seconds" }
    $relative = @($bystanders | Where-Object ParentProcessId -eq $locker | ForEach-Object ProcessId)
    Write-Host "The simulation got PID $locker after $([Starter403]::Tries) tries. Unrelated program $relative names it as its parent."

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Milliseconds 500
        $action = (Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | Where-Object { $_.target_pid -eq $locker -and $_.status -eq "active" } | Select-Object -Last 1
    } while (-not $action -and (Get-Date) -lt $deadline)
    if (-not $action) { throw "403 did not freeze the simulation" }
    Write-Host "PASS  403 froze the simulation"

    Start-Sleep -Seconds 1
    $frozen = @(Get-Process -Id $bystanders.ProcessId | Where-Object { @($_.Threads | Where-Object { $_.ThreadState -eq "Wait" -and $_.WaitReason -eq "Suspended" }).Count })
    if ($frozen) { throw "403 also froze unrelated program $($frozen.Id -join ', ')" }
    Write-Host "PASS  403 froze none of $($bystanders.Count) unrelated programs"
} finally {
    if ($locker) { Stop-Process -Id $locker -Force -ErrorAction SilentlyContinue }
    $bystanders | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
