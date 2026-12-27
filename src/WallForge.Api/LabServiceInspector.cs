using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace WallForge.Api;

/// <summary>Fixed, bounded, unprivileged reads of the local Docker lab; never accepts a command or unit from a request.</summary>
public sealed class LabServiceInspector
{
    private readonly SemaphoreSlim _singleRequest = new(1, 1);
    private readonly Func<string, string[], CancellationToken, Task<(int ExitCode, string Output)>> _run;
    public LabServiceInspector() : this(RunFixedAsync) { }
    internal LabServiceInspector(Func<string, string[], CancellationToken, Task<(int ExitCode, string Output)>> run) => _run = run;
    private static readonly Regex Unit = new(@"\A[A-Za-z0-9_.@:\\\-]{1,180}\.service\z", RegexOptions.CultureInvariant);
    private static readonly (string Package, string Service)[] Catalogue = [("ufw", "ufw.service"), ("openssh-server", "ssh.service"), ("nginx", "nginx.service")];

    public async Task<IResult> ReadAsync(CancellationToken cancel)
    {
        if (!await _singleRequest.WaitAsync(0, cancel)) return Results.Conflict(new {error = "A service inventory read is already in progress."});
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var files = await _run("/usr/bin/systemctl", ["list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"], timeout.Token);
            var active = await _run("/usr/bin/systemctl", ["list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--plain"], timeout.Token);
            if (files.ExitCode != 0 || active.ExitCode != 0) return Unavailable();
            var units = ParseUnits(files.Output, active.Output);
            var packages = new List<PackageRow>();
            foreach (var (package, service) in Catalogue)
            {
                var policy = await _run("/usr/bin/apt-cache", ["policy", package], timeout.Token);
                var installed = await _run("/usr/bin/dpkg-query", ["-W", "-f=${db:Status-Abbrev}\t${Version}\n", package], timeout.Token);
                packages.Add(ParsePackage(package, service, installed, policy));
            }
            return Results.Ok(new { units, catalog = packages, mode = "docker-lab", readOnly = true });
        }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
        { return Unavailable(); }
        finally { _singleRequest.Release(); }
    }

    private static IResult Unavailable() => Results.Json(new {error = "Docker lab service inventory unavailable. A running local systemd manager, container-local D-Bus and readable package metadata are required; no host or fabricated data is shown."}, statusCode:503);

    internal static ServiceRow[] ParseUnits(string files, string active)
    {
        var rows = new SortedDictionary<string, ServiceRow>(StringComparer.Ordinal);
        foreach (var line in files.Split('\n'))
        {
            var fields = Fields(line);
            if (fields.Length >= 2 && Unit.IsMatch(fields[0])) rows[fields[0]] = new(fields[0], fields[1], "not loaded", "unknown", "unknown", []);
        }
        foreach (var line in active.Split('\n'))
        {
            var fields = Fields(line);
            if (fields.Length >= 4 && Unit.IsMatch(fields[0]))
            {
                var boot = rows.TryGetValue(fields[0], out var previous) ? previous.Boot : "unknown";
                rows[fields[0]] = new(fields[0], boot, fields[1], fields[2], fields[3], []);
            }
        }
        if (rows.Count > 1500) throw new IOException("Service inventory exceeds the bounded response.");
        return [.. rows.Values];
    }

    internal static PackageRow ParsePackage(string package, string service, (int ExitCode, string Output) installed, (int ExitCode, string Output) policy)
    {
        string version = "unknown";
        if (installed.ExitCode == 1) version = "(none)";
        else if (installed.ExitCode == 0)
        {
            var parts = installed.Output.TrimEnd().Split('\t');
            if (parts.Length == 2 && parts[0].Length >= 2)
                version = parts[0][1] == 'i' ? parts[1] : $"not installed ({parts[0].Trim()})";
        }
        var candidate = policy.ExitCode == 0 ? policy.Output.Split('\n').Select(x => x.Trim()).FirstOrDefault(x => x.StartsWith("Candidate: ", StringComparison.Ordinal))?[11..] : null;
        return new(package, service, version, candidate ?? "unknown (local APT cache)", []);
    }

    private static string[] Fields(string line) => line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    internal static async Task<(int ExitCode, string Output)> RunFixedAsync(string path, string[] arguments, CancellationToken cancel)
    {
        // Only fixed private call sites above supply these arguments. No shell, sudo, D-Bus address override or inherited pager/environment.
        using var process = new Process { StartInfo = new ProcessStartInfo(path) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true }};
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        process.StartInfo.Environment.Clear();
        process.StartInfo.Environment["LC_ALL"] = "C";
        process.StartInfo.Environment["PATH"] = "/usr/bin:/bin";
        process.StartInfo.Environment["SYSTEMD_COLORS"] = "0";
        process.StartInfo.Environment["SYSTEMD_PAGER"] = "";
        if (!process.Start()) throw new InvalidOperationException("Could not start read-only process.");
        try
        {
            var stdout = ReadBoundedAsync(process.StandardOutput, cancel);
            var stderr = ReadBoundedAsync(process.StandardError, cancel);
            await Task.WhenAll(stdout, stderr, process.WaitForExitAsync(cancel));
            return (process.ExitCode, stdout.Result);
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree:true);
        }
    }

    internal static async Task<string> ReadBoundedAsync(TextReader reader, CancellationToken cancel)
    {
        var output = new StringBuilder();
        var buffer = new char[4096];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), cancel)) > 0)
        {
            if (output.Length + count > 256 * 1024) throw new IOException("Service inspection output exceeded the limit.");
            output.Append(buffer, 0, count);
        }
        return output.ToString();
    }

    internal sealed record ServiceRow(string Unit, string Boot, string Load, string Active, string Sub, string[] Actions);
    internal sealed record PackageRow(string Package, string Unit, string Installed, string Candidate, string[] Job);
}
