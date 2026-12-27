using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace WallForge.Api;

public sealed record HostOverview(string Scope, string? HostName, string? OsName, string? OsVersion,
    string? Kernel, string Architecture, string Cgroup, double? UptimeSeconds, HostCpu? Cpu,
    HostMemory? Memory, HostDisk? RootFilesystem, DateTimeOffset ObservedAtUtc);
public sealed record HostCpu(int? LogicalCpus, double? QuotaCores, string QuotaState, double? UsedCores);
public sealed record HostMemory(long? UsedBytes, long? LimitBytes, string LimitState);
public sealed record HostDisk(long TotalBytes, long AvailableBytes);

/// <summary>Read-only fixed-path Linux metrics. Never substitute host procfs usage for container usage.</summary>
public sealed class HostOverviewInspector
{
    private readonly SemaphoreSlim sampling = new(1, 1);
    private readonly Func<string, string?> read;
    private readonly Func<HostDisk?> disk;
    private readonly Func<double?> containerUptime;
    public HostOverviewInspector() : this(ReadFixed, () => ReadDisk(), () => ReadContainerUptime()) { }
    internal HostOverviewInspector(Func<string, string?> read, Func<HostDisk?> disk, Func<double?> containerUptime)
    { this.read = read; this.disk = disk; this.containerUptime = containerUptime; }

    public async Task<HostOverview?> SampleAsync(DeploymentMode mode, CancellationToken ct)
    {
        if (!await sampling.WaitAsync(0, ct)) return null;
        try
        {
            var scope = !OperatingSystem.IsLinux() ? "unknown" : mode.Native ? "native" :
                mode.Name is "docker-lab" or "docker-writable-lab" ? "container" : "unknown";
            return await CollectAsync(scope, ct);
        }
        finally { sampling.Release(); }
    }

    internal async Task<HostOverview> CollectAsync(string scope, CancellationToken ct)
    {
        const string cg = "/sys/fs/cgroup/";
        var os = read("/etc/os-release") ?? "";
        var kernel = read("/proc/sys/kernel/osrelease")?.Trim();
        var cgroup = "not-applicable";
        HostCpu? cpu = null;
        HostMemory? memory = null;
        double? uptime = null;
        HostDisk? root = null;
        if (scope == "native")
        {
            int? cores = CountCpuSet(read("/sys/devices/system/cpu/online"));
            var first = CpuStat(read("/proc/stat"));
            await Task.Delay(150, ct);
            var second = CpuStat(read("/proc/stat"));
            double? used = first is {} a && second is {} b && b.Total > a.Total &&
                b.Idle >= a.Idle && b.Idle - a.Idle <= b.Total - a.Total && cores is int c
                ? Math.Round(c * (1d - (b.Idle - a.Idle) / (double)(b.Total - a.Total)), 2) : null;
            cpu = new(cores, null, "not-applicable", used);
            var mem = read("/proc/meminfo");
            var total = MemBytes(mem, "MemTotal:");
            var available = MemBytes(mem, "MemAvailable:");
            memory = new(total is long t && available is long av && av <= t ? t-av : null, total,
                total is > 0 ? "limited" : "unavailable");
            uptime = Number(read("/proc/uptime")?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault());
            root = disk();
        }
        else if (scope == "container")
        {
            var pidCgroup = read("/proc/1/cgroup") ?? "";
            cgroup = pidCgroup.Split('\n').Any(x => x.StartsWith("0::", StringComparison.Ordinal)) ? "v2" :
                pidCgroup.Contains(":", StringComparison.Ordinal) ? "v1" : "unavailable";
            // Only a private cgroup root covering container PID 1 is acceptable. A host/shared
            // hierarchy (e.g. /docker/<id>) must not be used, even if its files are readable.
            if (cgroup == "v2" && (pidCgroup.Split('\n').Contains("0::/") || pidCgroup.Split('\n').Contains("0::/init.scope"))
                && read(cg + "cgroup.controllers") is not null)
            {
                var cores = CountCpuSet(read(cg + "cpuset.cpus.effective"));
                var quota = Quota(read(cg + "cpu.max"));
                var start = Stopwatch.GetTimestamp();
                var first = Value(read(cg + "cpu.stat"), "usage_usec");
                await Task.Delay(150, ct);
                var second = Value(read(cg + "cpu.stat"), "usage_usec");
                var elapsed = Stopwatch.GetElapsedTime(start).TotalSeconds;
                double? used = first is long a && second is long b && b >= a && elapsed > 0
                    ? Math.Round((b-a) / 1_000_000d / elapsed, 2) : null;
                cpu = new(cores, quota.Cores, quota.State, used);
                var max = read(cg + "memory.max")?.Trim();
                var limit = Positive(max);
                var current = Positive(read(cg + "memory.current")?.Trim(), allowZero: true);
                memory = new(current, limit, max == "max" ? "unlimited" : limit is > 0 ? "limited" : "unavailable");
            }
            uptime = containerUptime();
            root = disk();
        }
        ct.ThrowIfCancellationRequested();
        return new(scope, scope == "native" ? Environment.MachineName : null,
            OsValue(os, "PRETTY_NAME"), OsValue(os, "VERSION_ID"), kernel,
            RuntimeInformation.OSArchitecture.ToString(), cgroup, uptime, cpu, memory, root, DateTimeOffset.UtcNow);
    }

    internal static string? OsValue(string text, string key)
    {
        var line = text.Split('\n').FirstOrDefault(x => x.StartsWith(key + "=", StringComparison.Ordinal));
        var value = line?[(key.Length+1)..].Trim().Trim('"', '\'');
        return string.IsNullOrWhiteSpace(value) ? null : value.Length <= 160 ? value : value[..160];
    }
    internal static int? CountCpuSet(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return null;
        var seen = new HashSet<int>();
        foreach (var item in input.Trim().Split(','))
        {
            var bounds = item.Split('-');
            if (bounds.Length > 2 || !int.TryParse(bounds[0], out int a) || a < 0 || a > 65535) return null;
            int b = a;
            if (bounds.Length == 2 && (!int.TryParse(bounds[1], out b) || b < a || b > 65535)) return null;
            for (var i = a; i <= b; i++) seen.Add(i);
        }
        return seen.Count;
    }
    private static double? Number(string? text) => double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number)
        && double.IsFinite(number) && number >= 0 ? number : null;
    private static long? Positive(string? text, bool allowZero = false) => long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
        && (allowZero ? n >= 0 : n > 0) ? n : null;
    private static long? Value(string? text, string key)
    {
        var line = text?.Split('\n').FirstOrDefault(x => x.StartsWith(key + " ", StringComparison.Ordinal));
        return Positive(line?[(key.Length+1)..].Trim(), true);
    }
    private static long? MemBytes(string? text, string key)
    {
        var line = text?.Split('\n').FirstOrDefault(x => x.StartsWith(key + " ", StringComparison.Ordinal));
        var fields = line?.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return fields is { Length: 3 } && fields[2] == "kB" && Positive(fields[1], true) is long n && n <= long.MaxValue / 1024 ? n*1024 : null;
    }
    private static (long Total, long Idle)? CpuStat(string? text)
    {
        var line = text?.Split('\n').FirstOrDefault(x => x.StartsWith("cpu ", StringComparison.Ordinal));
        var fields = line?.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields is not { Length: >= 5 }) return null;
        long total = 0, idle = 0;
        for (var i = 1; i < Math.Min(fields.Length, 9); i++)
        {
            if (Positive(fields[i], true) is not long value || total > long.MaxValue-value) return null;
            total += value;
            if (i is 4 or 5) idle += value;
        }
        return (total, idle);
    }
    private static (double? Cores, string State) Quota(string? value)
    {
        var fields = value?.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fields is not { Length: 2 } || Positive(fields[1]) is not long period) return (null, "unavailable");
        return fields[0] == "max" ? (null, "unlimited") :
            Positive(fields[0]) is long quota ? (quota / (double)period, "limited") : (null, "unavailable");
    }
    internal static string? ReadFixed(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var reader = new StreamReader(stream);
            // Bound every fixed system read, including synthetic oversized files.
            var buffer = new char[16385];
            int length = 0;
            if (path == "/proc/stat")
            {
                while (length < buffer.Length)
                {
                    int next = reader.Read();
                    if (next < 0 || next == '\n') break;
                    buffer[length++] = (char)next;
                }
            }
            else length = reader.ReadBlock(buffer, 0, buffer.Length);
            return length == buffer.Length ? null : new string(buffer, 0, length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
    internal static HostDisk? ReadDisk(string root = "/")
    {
        try { var drive = new DriveInfo(root); return new(drive.TotalSize, drive.AvailableFreeSpace); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
    internal static double? ReadContainerUptime(int pidNumber = 1)
    {
        try
        {
            using var pid = Process.GetProcessById(pidNumber);
            return Math.Max(0, (DateTime.UtcNow - pid.StartTime.ToUniversalTime()).TotalSeconds);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception) { return null; }
    }
}
