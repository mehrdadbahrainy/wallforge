using WallForge.Api;
internal static class HostOverviewTests
{
    internal static async Task RunAsync(Action<bool,string> verify)
    {
        var values = new Dictionary<string, string> {
            ["/etc/os-release"] = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"",
            ["/proc/sys/kernel/osrelease"] = "6.8.0\n",
            ["/sys/devices/system/cpu/online"] = "0-3,6\n",
            ["/proc/meminfo"] = "MemTotal:       10000 kB\nMemAvailable:     4000 kB\n",
            ["/proc/uptime"] = "1000.20 222.00",
            ["/proc/1/cgroup"] = "0::/init.scope\n",
            ["/sys/fs/cgroup/cgroup.controllers"] = "cpu memory cpuset",
            ["/sys/fs/cgroup/cpuset.cpus.effective"] = "2-4",
            ["/sys/fs/cgroup/cpu.max"] = "150000 100000",
            ["/sys/fs/cgroup/memory.max"] = "10000000",
            ["/sys/fs/cgroup/memory.current"] = "2000000"
        };
        int stat = 0, cstat = 0;
        var seen = new List<string>();
        var inspector = new HostOverviewInspector(path => {
            seen.Add(path);
            if (path == "/proc/stat") return ++stat == 1 ? "cpu 100 0 0 100 0 0 0 0 20 0" : "cpu 150 0 0 150 0 0 0 0 30 0";
            if (path == "/sys/fs/cgroup/cpu.stat") return $"usage_usec {++cstat*10000}\n";
            return values.GetValueOrDefault(path);
        }, () => new HostDisk(100,50), () => 40);
        var native = await inspector.CollectAsync("native", default);
        verify(native.Scope == "native" && native.OsName == "Ubuntu 24.04 LTS" && native.OsVersion == "24.04" &&
            native.Cpu is {LogicalCpus:5, UsedCores:2.5} && native.Memory is {UsedBytes:6144000, LimitBytes:10240000} &&
            native.RootFilesystem is {AvailableBytes:50} && native.UptimeSeconds == 1000.2, "native metrics read actual source values");
        seen.Clear();
        var container = await inspector.CollectAsync("container", default);
        verify(container.Cgroup == "v2" && container.HostName is null && container.Cpu is {LogicalCpus:3,QuotaCores:1.5,QuotaState:"limited",UsedCores:>=0} &&
            container.Memory is {UsedBytes:2000000,LimitBytes:10000000,LimitState:"limited"} && container.UptimeSeconds == 40 &&
            !seen.Any(x => x is "/proc/meminfo" or "/proc/stat" or "/proc/uptime"), "container uses only its cgroup, not native CPU/memory/uptime");
        values["/sys/fs/cgroup/cpu.max"] = "max 100000";
        values["/sys/fs/cgroup/memory.max"] = "max";
        container = await inspector.CollectAsync("container", default);
        verify(container.Cpu is {QuotaState:"unlimited",QuotaCores:null} && container.Memory is {LimitState:"unlimited",LimitBytes:null}, "unlimited container does not infer a host limit");
        values["/sys/fs/cgroup/cpu.max"] = "0 broken";
        values["/sys/fs/cgroup/memory.max"] = "invalid";
        values["/sys/fs/cgroup/memory.current"] = "0";
        container = await inspector.CollectAsync("container", default);
        verify(container.Cpu?.QuotaState == "unavailable" && container.Memory is {UsedBytes:0,LimitState:"unavailable"}, "unknown limits are not zero, real zero usage is retained");
        values["/proc/1/cgroup"] = "0::/docker/fixture";
        seen.Clear();
        container = await inspector.CollectAsync("container", default);
        verify(container.Cpu is null && container.Memory is null && !seen.Any(x=>x.StartsWith("/sys/fs/cgroup/")), "shared hierarchy refuses potentially host-scoped usage");
        values["/proc/1/cgroup"] = "6:memory:/";
        verify((await inspector.CollectAsync("container", default)).Cgroup == "v1", "cgroup v1 explicitly detected but unsupported");
        var missing = new HostOverviewInspector(_=>null,()=>null,()=>null);
        var unknown = await missing.CollectAsync("unknown", default);
        verify(unknown.Cpu is null && unknown.Memory is null && unknown.RootFilesystem is null && unknown.OsName is null, "unknown environment no guesses");
        verify((await missing.CollectAsync("container",default)).Cgroup == "unavailable", "missing scope unavailable");
        var absentNative = await missing.CollectAsync("native", default);
        verify(absentNative.Cpu?.UsedCores is null && absentNative.Memory?.UsedBytes is null && absentNative.UptimeSeconds is null, "missing native counters unavailable");
        verify(HostOverviewInspector.CountCpuSet("1,1,3-4") == 3 && HostOverviewInspector.CountCpuSet("8-2") is null &&
            HostOverviewInspector.CountCpuSet("a") is null && HostOverviewInspector.CountCpuSet("1-2-3") is null &&
            HostOverviewInspector.CountCpuSet("65536") is null, "bounded cpuset parser");
        verify(HostOverviewInspector.OsValue("PRETTY_NAME="+new string('x',200),"PRETTY_NAME")?.Length == 160, "bounded identities");
        values["/proc/1/cgroup"] = "0::/\n";
        verify((await inspector.CollectAsync("container", default)).Cgroup == "v2", "private cgroup root PID 1 recognized");
        var decreasing = new HostOverviewInspector(path=>path == "/proc/stat" ? "cpu 0 0 0 0" : null,()=>null,()=>null);
        verify((await decreasing.CollectAsync("native", default)).Cpu?.UsedCores is null, "no CPU denominator does not fabricate usage");
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        try { await inspector.CollectAsync("native",cts.Token); throw new Exception("Expected sample cancellation"); }
        catch(OperationCanceledException) { verify(true, "sample cancellation honored"); }
        var running = inspector.SampleAsync(new DeploymentMode(false,false),default);
        if (OperatingSystem.IsLinux())
            verify(await inspector.SampleAsync(new DeploymentMode(false,false),default) is null, "concurrent samples bounded");
        await running;
        var fixture = Path.Combine(Path.GetTempPath(), "wf-overview-"+Guid.NewGuid().ToString("N"));
        try {
            verify(HostOverviewInspector.ReadFixed(fixture) is null, "unreadable missing fixed-path data");
            File.WriteAllText(fixture,new string('x',17000));
            verify(HostOverviewInspector.ReadFixed(fixture) is null, "oversized fixed-path read rejected");
        } finally { File.Delete(fixture); }
        verify(HostOverviewInspector.ReadContainerUptime(int.MaxValue) is null, "vanished container PID yields unavailable");
        if (OperatingSystem.IsLinux())
        {
            verify(HostOverviewInspector.ReadContainerUptime() is >= 0, "real container PID lifetime read");
            verify(HostOverviewInspector.ReadDisk() is {TotalBytes:>0}, "real fixed root filesystem read");
            verify(HostOverviewInspector.ReadDisk("/nonexistent-wf-overview-"+Guid.NewGuid().ToString("N")) is null, "unavailable root filesystem read");
            verify(HostOverviewInspector.ReadFixed("/proc/stat")?.StartsWith("cpu ", StringComparison.Ordinal) == true, "bounded real aggregate CPU row");
        }
        var actual = await new HostOverviewInspector().SampleAsync(DeploymentMode.Detect(File.Exists("/.dockerenv") ? "1" : null),default);
        verify(actual is not null && actual.ObservedAtUtc <= DateTimeOffset.UtcNow, "real fixed-path collector response");
    }
}
