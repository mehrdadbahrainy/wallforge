using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace WallForge.Api;

public sealed record StorageSnapshot(string Scope, string MountState, string DeviceState,
    StorageFilesystem[] Filesystems, StorageDevice[] Devices, int VirtualMounts, DateTimeOffset ObservedAtUtc);
public sealed record StorageMount(string Path, string Root, bool IsSystemRoot);
public sealed record StorageFilesystem(string DeviceId, string FileSystem, string? Source, StorageMount[] Mounts,
    string Kind, string MeasurementState, string? MeasuredAtPath, StorageUsage? Usage);
public sealed record StorageUsage(long TotalBytes, long UsedBytes, long FreeBytes, long AvailableBytes,
    long ReservedBytes, long? TotalInodes, long? FreeInodes);
public sealed record StorageDevice(string Name, string DeviceId, string Kind, long? SizeBytes,
    string? Parent, string[] Slaves, string MountState);

/// <summary>Unprivileged read-only inventory. Never accepts a client path or probes across a container boundary.</summary>
public sealed class StorageInspector
{
    internal const int MaxMounts = 2048, MaxDevices = 512, MaxProbes = 128;
    private const int MountLimit = 1024 * 1024;
    // JSON numbers must be represented exactly by browser IEEE-754 integers.
    private const long MaxExact = 9_007_199_254_740_991L;
    private readonly SemaphoreSlim sampling = new(1, 1);
    private readonly Func<string, int, string?> read;
    private readonly Func<StorageDevice[]?> devices;
    private readonly Func<MountInfo, CancellationToken, Task<StorageUsage?>> usage;
    private readonly Func<CancellationToken, Task<string>> detectScope;
    // A hard-stalled kernel stat may not die immediately on SIGKILL. Never spawn another probe in that case.
    private Process? stalled;
    public StorageInspector()
    {
        read = ReadBounded;
        devices = () => ReadDevices();
        usage = ProbeAsync;
        detectScope = DetectScopeAsync;
    }
    internal StorageInspector(Func<string, int, string?> read, Func<StorageDevice[]?> devices,
        Func<MountInfo, CancellationToken, Task<StorageUsage?>> usage, Func<CancellationToken, Task<string>>? detectScope = null)
    { this.read = read; this.devices = devices; this.usage = usage; this.detectScope = detectScope ?? (_ => Task.FromResult("native")); }

    public async Task<StorageSnapshot?> SampleAsync(DeploymentMode mode, CancellationToken ct)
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

    internal async Task<StorageSnapshot> CollectAsync(string scope, CancellationToken ct)
    {
        // Container mounts can borrow host backing devices; a native inventory implies host permission/scope.
        if (scope == "native")
            scope = await detectScope(ct);
        if (scope != "native" || read("/proc/1/comm", 32)?.Trim() != "systemd")
            return new(scope == "native" ? "unknown" : scope, "unavailable", "unavailable", [], [], 0, DateTimeOffset.UtcNow);
        var hostRaw = read("/proc/1/mountinfo", MountLimit);
        var serviceRaw = read("/proc/self/mountinfo", MountLimit);
        var host = ParseMountInfo(hostRaw);
        var service = ParseMountInfo(serviceRaw);
        var inventory = devices();
        var inventoryState = inventory is null ? "unavailable" : "observed";
        if (host is null)
            return new(scope, "unavailable", inventoryState, [], inventory ?? [], 0, DateTimeOffset.UtcNow);

        // For each known filesystem, group aliases rather than adding their capacity more than once.
        // Other filesystems are listed individually; anonymous/remote device IDs are not global identities.
        var virtualCount = host.Count(m => IsVirtual(m.Type));
        var groups = host.Where(m => m.Path == "/" || !IsVirtual(m.Type))
            .GroupBy(m => IsLocal(m.Type) && m.DeviceId != "0:0" ? (m.DeviceId, m.Type, "", 0) :
                  (m.DeviceId, m.Type, m.Source ?? "", m.Id))
            .OrderByDescending(g => g.Any(m => m.Path == "/"))
            .ThenBy(g => g.Min(m => m.Path), StringComparer.Ordinal).ToArray();
        var rows = new List<StorageFilesystem>(groups.Length);
        var probeCount = 0;
        using var sampleDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        sampleDeadline.CancelAfter(TimeSpan.FromSeconds(4));
        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            var entries = group.OrderByDescending(m => m.Path == "/").ThenBy(m => m.Path, StringComparer.Ordinal).ThenBy(m => m.Id).ToArray();
            var first = entries[0];
            var local = IsLocal(first.Type);
            // Verify that the service actually sees the host mount at exactly the same mountpoint and filesystem root.
            // A private/masked /home or tmp mount, hidden mount, or stacked duplicate must not silently report /.
            MountInfo? candidate = local && service is not null
                ? entries.FirstOrDefault(e => host.Count(h => h.Path == e.Path) == 1 &&
                    service.Count(s => s.Path == e.Path) == 1 && service.Any(s => SameMount(e,s))) : null;
            StorageUsage? metrics = null;
            string state = !local ? "not-probed" : candidate is null ? "not-visible" : "unavailable";
            if (candidate is not null && probeCount < MaxProbes && !sampleDeadline.IsCancellationRequested)
            {
                probeCount++;
                try { metrics = await usage(service!.Single(s => SameMount(candidate,s)), sampleDeadline.Token); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
                if (metrics is not null) state = "measured";
            }
            else if (candidate is not null) state = "budget-exhausted";
            rows.Add(new(first.DeviceId, first.Type, first.Source,
                entries.Select(m => new StorageMount(m.Path, m.Root, m.Path == "/")).ToArray(),
                local ? "local" : IsVirtual(first.Type) ? "virtual" : "other", state,
                metrics is null ? null : candidate?.Path, metrics));
        }
        // Invalidation of all measurements if topology changed during this bounded read. No fabricated partial matches.
        if (!string.Equals(hostRaw, read("/proc/1/mountinfo", MountLimit), StringComparison.Ordinal) ||
            !string.Equals(serviceRaw, read("/proc/self/mountinfo", MountLimit), StringComparison.Ordinal))
            return new(scope, "changed-retry", inventoryState, [], inventory ?? [], 0, DateTimeOffset.UtcNow);
        if (inventory is not null)
        {
            var mounted = host.Select(m => m.DeviceId).ToHashSet(StringComparer.Ordinal);
            var related = new HashSet<string>(inventory.Where(d => mounted.Contains(d.DeviceId)).Select(d => d.Name), StringComparer.Ordinal);
            // Follow only observed kernel topology, not name heuristics, for partition parents and mapped/RAID slaves.
            for (var i = 0; i < inventory.Length; i++)
            {
                var before = related.Count;
                foreach (var d in inventory.Where(d => related.Contains(d.Name)))
                {
                    if (d.Parent is not null) related.Add(d.Parent);
                    foreach (var slave in d.Slaves) related.Add(slave);
                }
                if (related.Count == before) break;
            }
            inventory = inventory.Select(d => d with { MountState = mounted.Contains(d.DeviceId) ? "direct" :
                related.Contains(d.Name) ? "related" : host.Any(m => IsLocal(m.Type) && m.DeviceId.StartsWith("0:",StringComparison.Ordinal)) ? "unknown" : "not-observed" }).ToArray();
        }
        ct.ThrowIfCancellationRequested();
        return new(scope, "observed", inventoryState, rows.ToArray(), inventory ?? [], virtualCount, DateTimeOffset.UtcNow);
    }

    internal sealed record MountInfo(int Id, string DeviceId, string Root, string Path, string Type, string? Source);
    private static bool SameMount(MountInfo a, MountInfo b) => a.DeviceId == b.DeviceId && a.Type == b.Type && a.Root == b.Root && a.Path == b.Path;
    private static bool IsLocal(string type) => type is "ext2" or "ext3" or "ext4" or "xfs" or "btrfs" or "vfat" or "exfat" or "ntfs3" or "f2fs" or "zfs" or "bcachefs" or "jfs" or "reiserfs" or "squashfs";
    private static bool IsVirtual(string type) => type is "proc" or "sysfs" or "devtmpfs" or "devpts" or "tmpfs" or "cgroup" or "cgroup2" or "mqueue" or "hugetlbfs" or "debugfs" or "tracefs" or "securityfs" or "pstore" or "configfs" or "efivarfs" or "bpf" or "autofs" or "ramfs" or "binfmt_misc" or "fusectl" or "nsfs" or "rpc_pipefs";
    private static readonly Regex DeviceNumber = new(@"\A[0-9]{1,10}:[0-9]{1,10}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex DeviceName = new(@"\A[A-Za-z0-9_.!+\-]{1,128}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex FsType = new(@"\A[A-Za-z0-9_.+\-]{1,64}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex SafeSource = new(@"\A/dev/[A-Za-z0-9_.+!\-/]{1,240}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    internal static bool IsSafeDeviceName(string? name) => name is not null && DeviceName.IsMatch(name) && name is not "." and not "..";

    internal static MountInfo[]? ParseMountInfo(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw.Length > MountLimit || !raw.EndsWith('\n')) return null;
        var lines = raw.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length is 0 or > MaxMounts) return null;
        var ids = new HashSet<int>();
        var result = new List<MountInfo>(lines.Length);
        foreach (var line in lines)
        {
            var parts = line.Split(' ');
            var separator = Array.IndexOf(parts, "-");
            if (separator < 6 || parts.Length != separator + 4 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
                id <= 0 || !ids.Add(id) || !DeviceNumber.IsMatch(parts[2]) || !FsType.IsMatch(parts[separator+1])) return null;
            var type = parts[separator+1];
            var root = DecodePath(parts[3]); var path = DecodePath(parts[4]);
            // Kernel nsfs bind mounts may describe their non-directory root as net:[inode]
            // (also other namespace types) rather than an absolute path. Keep the mountpoint
            // and identity for duplicate detection, count this known pseudo mount, and never
            // expose or probe its opaque root. Do not forgive malformed local/other records.
            if (root is null && type == "nsfs" && path != "/" && IsNamespaceRoot(parts[3])) root = "<namespace>";
            if (root is null || path is null) return null;
            // Do not expose mount options, labels, credentials, server shares or arbitrary remote source strings.
            var source = SafeSource.IsMatch(parts[separator+2]) ? parts[separator+2] : null;
            result.Add(new(id, parts[2], root, path, type, source));
        }
        return result.Any(m => m.Path == "/") ? result.ToArray() : null;
    }

    // Linux nsfs dentry names have a namespace-kind prefix and decimal inode.
    internal static bool IsNamespaceRoot(string value)
    {
        if (value.Length is < 7 or > 48 || !value.EndsWith(']')) return false;
        int split = value.IndexOf(":[", StringComparison.Ordinal);
        return split > 0 && (value[..split] is "net" or "mnt" or "uts" or "ipc" or "user" or "pid" or "pid_for_children" or "cgroup" or "time" or "time_for_children")
            && value.Length > split + 3 && value.AsSpan(split + 2, value.Length - split - 3).IndexOfAnyExceptInRange('0', '9') < 0;
    }

    internal static string? DecodePath(string encoded)
    {
        if (encoded.Length is 0 or > 4096 || encoded[0] != '/') return null;
        var output = new StringBuilder(encoded.Length);
        for (int i = 0; i < encoded.Length; i++)
        {
            var ch = encoded[i];
            if (ch == '\\')
            {
                if (i + 3 >= encoded.Length) return null;
                ch = encoded.Substring(i+1, 3) switch { "040" => ' ', "011" => '\t', "012" => '\n', "134" => '\\', _ => '\0' };
                i += 3;
            }
            // Reject control characters rather than treating hostile/ambiguous paths as executable or hidden UI labels.
            if (char.IsControl(ch)) return null;
            output.Append(ch);
        }
        var path = output.ToString();
        return path.Split('/').Any(s => s is "." or "..") ? null : path;
    }

    internal static string? ReadBounded(string path, int max)
    {
        try
        {
            using var reader = new StreamReader(File.OpenRead(path), new UTF8Encoding(false, true));
            var buffer = new char[Math.Min(max + 1,4096)];
            var output = new StringBuilder();
            int count;
            while ((count = reader.Read(buffer,0,buffer.Length)) > 0)
            {
                if (output.Length + count > max) return null;
                output.Append(buffer,0,count);
            }
            return output.ToString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException) { return null; }
    }

    internal static StorageDevice[]? ReadDevices(Func<IEnumerable<string>>? enumerate = null)
    {
        try
        {
            var paths = (enumerate?.Invoke() ?? Directory.EnumerateDirectories("/sys/class/block")).Take(MaxDevices + 1).ToArray();
            if (paths.Length > MaxDevices) return null;
            var output = new List<StorageDevice>();
            foreach (var path in paths)
            {
                var name = Path.GetFileName(path);
                if (!IsSafeDeviceName(name)) return null;
                var id = ReadBounded(path + "/dev", 64)?.Trim();
                if (id is null || !DeviceNumber.IsMatch(id)) return null;
                var partition = File.Exists(path + "/partition");
                var size = BoundedNumber(ReadBounded(path + "/size", 64)?.Trim());
                long? bytes = size is long s && s <= MaxExact / 512 ? s * 512 : null;
                var parent = partition ? (new DirectoryInfo(path).ResolveLinkTarget(true) as DirectoryInfo)?.Parent?.Name : null;
                if (parent is not null && !IsSafeDeviceName(parent)) return null;
                var slavesPath = path + "/slaves";
                var slaves = Directory.Exists(slavesPath) ? Directory.EnumerateDirectories(slavesPath).Take(MaxDevices+1).Select(Path.GetFileName).ToArray() : [];
                if (slaves.Length > MaxDevices || slaves.Any(s => !IsSafeDeviceName(s))) return null;
                var kind = partition ? "partition" : name.StartsWith("dm-",StringComparison.Ordinal) ? "mapped" :
                    name.StartsWith("md",StringComparison.Ordinal) ? "raid" : name.StartsWith("loop",StringComparison.Ordinal) ? "loop" :
                    name.StartsWith("ram",StringComparison.Ordinal) || name.StartsWith("zram",StringComparison.Ordinal) ? "memory" : "disk";
                output.Add(new(name,id,kind,bytes,parent,slaves.Select(s=>s!).Order(StringComparer.Ordinal).ToArray(),"unknown"));
            }
            return output.OrderBy(d => d.Name, StringComparer.Ordinal).ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }

    private static long? BoundedNumber(string? value) => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
        && n >= 0 && n <= MaxExact ? n : null;
    internal static StorageUsage? ParseStat(string raw)
    {
        var values = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(BoundedNumber).ToArray();
        if (values.Length != 6 || values.Any(n => n is null)) return null;
        var unit = values[0]!.Value; var blocks = values[1]!.Value; var free = values[2]!.Value; var avail = values[3]!.Value;
        var inodes = values[4]!.Value; var freeInodes = values[5]!.Value;
        if (unit <= 0 || blocks <= 0 || blocks > MaxExact/unit || free > blocks || avail > free) return null;
        return new(unit*blocks,unit*(blocks-free),unit*free,unit*avail,unit*(free-avail),
            inodes > 0 && freeInodes <= inodes ? inodes : null, inodes > 0 && freeInodes <= inodes ? freeInodes : null);
    }

    private async Task<string> DetectScopeAsync(CancellationToken ct)
    {
        if (File.Exists("/run/.containerenv") || File.Exists("/.dockerenv") || File.Exists("/run/systemd/container")) return "container";
        // Exit 1 and exact 'none' is the documented non-container result; no fallback to PID 1 alone.
        var result = await RunFixedAsync("/usr/bin/systemd-detect-virt", ["--container"], ct);
        return ScopeFromDetection(result);
    }
    internal static string ScopeFromDetection((int Exit,string Output)? result)
    {
        if (result is { } known && known.Exit == 1 && known.Output == "none") return "native";
        if (result is { } detected && detected.Exit == 0) return "container";
        return "unknown";
    }

    // The fd pins the actual resolved mount. The kernel fdinfo mount ID and st_dev must match
    // service mountinfo. A covering ancestor, hidden descendant, alias race or symlink cannot
    // silently attribute another filesystem's statvfs values. This runs as the service user,
    // with an isolated Python interpreter; it performs no file writes.
    private const string StatProbe = """
        import os, sys
        path, mount, device = sys.argv[1:]
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = open('/proc/self/fdinfo/'+str(fd), encoding='ascii').read(4096)
            ids = [line.split()[1] for line in info.splitlines() if line.startswith('mnt_id:')]
            d = os.fstat(fd).st_dev
            if ids != [mount] or f'{os.major(d)}:{os.minor(d)}' != device:
                sys.exit(3)
            s = os.fstatvfs(fd)
            print(s.f_frsize,s.f_blocks,s.f_bfree,s.f_bavail,s.f_files,s.f_ffree)
        finally:
            os.close(fd)
        """;

    private async Task<StorageUsage?> ProbeAsync(MountInfo mount, CancellationToken ct)
    {
        var result = await RunFixedAsync("/usr/bin/python3", ["-I","-c",StatProbe,mount.Path,mount.Id.ToString(CultureInfo.InvariantCulture),mount.DeviceId],ct);
        return result is { } sample && sample.Exit == 0 ? ParseStat(sample.Output) : null;
    }

    internal static bool IsProbeStalled(ref Process? process)
    {
        if (process is null) return false;
        if (!process.HasExited) return true;
        process.Dispose(); process = null;
        return false;
    }

    internal async Task<(int Exit,string Output)?> RunFixedAsync(string executable, string[] arguments, CancellationToken ct)
    {
        if (IsProbeStalled(ref stalled)) return null;
        var start = new ProcessStartInfo(executable) { UseShellExecute=false, RedirectStandardOutput=true, RedirectStandardError=true, CreateNoWindow=true };
        foreach(var arg in arguments) start.ArgumentList.Add(arg);
        start.Environment.Clear(); start.Environment["LC_ALL"]="C"; start.Environment["PATH"]="/usr/bin:/bin";
        var process = new Process { StartInfo=start };
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromMilliseconds(350));
        bool started = false;
        Task? aggregate = null;
        try
        {
            ct.ThrowIfCancellationRequested();
            if (!process.Start()) return null;
            started = true;
            var output = LabServiceInspector.ReadBoundedAsync(process.StandardOutput,limit.Token);
            var error = LabServiceInspector.ReadBoundedAsync(process.StandardError,limit.Token);
            aggregate=Task.WhenAll(output,error,process.WaitForExitAsync(limit.Token));
            // Do not rely on every underlying pipe cancellation settling before the hard deadline.
            await aggregate.WaitAsync(limit.Token);
            return output.Result.Length <= 256 ? (process.ExitCode,output.Result.Trim()) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or OperationCanceledException) { return null; }
        finally
        {
            if (aggregate is not null) _ = aggregate.ContinueWith(static task => { _ = task.Exception; }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted|TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (started && !process.HasExited)
            {
                try { process.Kill(); } catch (Exception ex) when(ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                if (!process.HasExited) stalled = process;
            }
            if (stalled != process) process.Dispose();
        }
    }
}
