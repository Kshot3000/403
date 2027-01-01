# Temporary: who keeps the PID of an ended parent taken?
Add-Type @"
using System; using System.ComponentModel; using System.Runtime.InteropServices; using System.Text;
public static class P403 {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Startup { public int Size; public string A, B, C; public int D, E, F, G, H, I, J, K; public short L, M; public IntPtr N, O, P, Q; }
    [StructLayout(LayoutKind.Sequential)]
    struct Started { public IntPtr Process, Thread; public int Pid, Tid; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string app, StringBuilder command, IntPtr a, IntPtr b, bool inherit, uint flags, IntPtr env, string folder, ref Startup startup, out Started started);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    public static int Run(string command, uint flags) {
        var s = new Startup(); s.Size = Marshal.SizeOf(typeof(Startup)); Started p;
        if (!CreateProcessW(null, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null, ref s, out p)) throw new Win32Exception();
        WaitForSingleObject(p.Process, 10000); CloseHandle(p.Thread); CloseHandle(p.Process); return p.Pid;
    }
    public static bool Taken(int pid) { var h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return false; CloseHandle(h); return true; }
}
"@
function Report($What, $Pids) { foreach ($wait in 1, 4) { Start-Sleep $wait; "$What`: $(@($Pids | Where-Object { [P403]::Taken($_) }).Count) of $($Pids.Count) PIDs still taken" } }
$cmd = 'cmd.exe /d /c start "" /b ping.exe -n 100 127.0.0.1'
$a = foreach ($n in 1..15) { $p = Start-Process cmd.exe -ArgumentList '/d /c start "" /b ping.exe -n 100 127.0.0.1' -WindowStyle Hidden -PassThru; $p.WaitForExit(); $p.Id; $p.Dispose() }
Report "Start-Process" $a
Remove-Variable p; [GC]::Collect(); [GC]::WaitForPendingFinalizers(); Report "after GC" $a
Report "no window" @(foreach ($n in 1..15) { [P403]::Run($cmd, 0x08000000) })
Report "detached" @(foreach ($n in 1..15) { [P403]::Run($cmd, 8) })
Report "no child" @(foreach ($n in 1..15) { [P403]::Run('cmd.exe /d /c rem', 0x08000000) })
Get-Process ping -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1; Report "Start-Process, children ended" $a
