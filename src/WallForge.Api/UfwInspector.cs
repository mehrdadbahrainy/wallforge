using System.Diagnostics;

namespace WallForge.Api;

public sealed record FirewallSnapshot(bool Available, string Status, string[] Rules, string? Error);

/// <summary>Execute only one fixed, read-only sudo command. No user-controlled args or shell.</summary>
public sealed class UfwInspector
{
    public Task<FirewallSnapshot> GetStatusAsync(CancellationToken cancel) =>
        GetStatusCoreAsync(RunFixedCommandAsync, cancel);

    internal static async Task<FirewallSnapshot> GetStatusCoreAsync(
        Func<CancellationToken, Task<(int ExitCode, string Output)>> run, CancellationToken cancel)
    {
        if (!OperatingSystem.IsLinux())
            return new(false, "unsupported", [], "Linux is required.");
        cancel.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var result = await run(timeout.Token);
            if (result.ExitCode != 0)
                return new(false, "unavailable", [], "UFW status cannot be read. Check the documented sudoers permission.");
            return Parse(result.Output);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        { return new(false, "unavailable", [], "Firewall inspection timed out."); }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        { return new(false, "unavailable", [], "The read-only firewall inspector is unavailable."); }
    }

    private static Task<(int ExitCode, string Output)> RunFixedCommandAsync(CancellationToken cancel) =>
        RunCommandCoreAsync(cancel, process => process.Start());

    internal static async Task<(int ExitCode, string Output)> RunCommandCoreAsync(CancellationToken cancel, Func<Process, bool> start)
    {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo("/usr/bin/sudo")
                {
                    UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = true, CreateNoWindow = true
                }
            };
            process.StartInfo.ArgumentList.Add("-n");
            // Enforce the deadline inside the privileged process tree, not only in .NET.
            // These exact arguments must match the root-owned sudoers policy.
            process.StartInfo.ArgumentList.Add("/usr/bin/timeout");
            process.StartInfo.ArgumentList.Add("--signal=TERM");
            process.StartInfo.ArgumentList.Add("--kill-after=1s");
            process.StartInfo.ArgumentList.Add("6s");
            process.StartInfo.ArgumentList.Add("/usr/sbin/ufw");
            process.StartInfo.ArgumentList.Add("status");
            process.StartInfo.ArgumentList.Add("numbered");
            process.StartInfo.Environment["LC_ALL"] = "C";
            if (!start(process)) throw new InvalidOperationException("Unable to start UFW.");
            var stdout = process.StandardOutput.ReadToEndAsync(cancel);
            var stderr = process.StandardError.ReadToEndAsync(cancel);
            await Task.WhenAll(stdout, stderr, process.WaitForExitAsync(cancel));
            return (process.ExitCode, stdout.Result);
    }

    public static FirewallSnapshot Parse(string raw)
    {
        var lines = raw.Replace("\r", "", StringComparison.Ordinal).Split('\n');
        var header = lines.Select(x => x.Trim()).FirstOrDefault(x => x.StartsWith("Status:", StringComparison.OrdinalIgnoreCase));
        if (header is null) return new(false, "unknown", [], "UFW output could not be parsed.");
        var status = header[7..].Trim().ToLowerInvariant();
        if (status is not ("active" or "inactive")) return new(false, "unknown", [], "Unrecognized UFW state.");
        var rules = lines.Select(x => x.Trim()).Where(x => x.StartsWith("[", StringComparison.Ordinal) && x.Contains(']')).ToArray();
        return new(true, status, rules, null);
    }
}
