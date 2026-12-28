using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WallForge.Api;

/// <summary>Local APT metadata only: no shell, refresh, repositories, network or privilege escalation.</summary>
public sealed class AptCatalogueInspector
{
    internal delegate Task<int> ReadCommand(string executable, string[] arguments, Action<string> line, int maxChars, CancellationToken cancel);
    private readonly ReadCommand _read;
    private readonly Func<string, CacheObservation?> _observe;
    private readonly SemaphoreSlim _singleRequest = new(1,1);
    private readonly Queue<long> _recentReads = new();
    private static readonly Regex NamePattern = new(@"\A[a-z0-9][a-z0-9+.-]{0,127}\z", RegexOptions.CultureInvariant);
    private static readonly Regex QueryPattern = new(@"\A[a-z0-9+.-]{0,64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex VersionPattern = new(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex IndexPattern = new(@"_Packages(?:\.(?:lz4|gz|xz|bz2|zst))?\z", RegexOptions.CultureInvariant);
    private static readonly Regex ServicePattern = new(@"\A[A-Za-z0-9_.@:\\\-]{1,180}\.service\z", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> Supported = new(StringComparer.Ordinal) { "ufw", "openssh-server", "nginx" };
    public const int DefaultLimit = 20;
    public const int MaxLimit = 25;
    private const int SearchBudget = 32 * 1024 * 1024;
    private const int SmallBudget = 256 * 1024;
    private const int OwnershipBudget = 256 * 1024;
    internal sealed record CacheObservation(string Version, DateTime OldestIndexUtc, DateTime NewestIndexUtc, int IndexCount);
    internal sealed record PackageSummary(string Name, string? Description);
    internal sealed record PolicyRow(string Installed, string Candidate);
    internal sealed record PackageRow(string Name, string? Description, string InstalledState, string? InstalledVersion, string CandidateState,
        string? CandidateVersion, bool InstallationSupported, string ServiceEvidence, string[] Units, bool UnitsTruncated);

    public AptCatalogueInspector() : this(RunBoundedAsync, ObserveCache) {}
    internal AptCatalogueInspector(ReadCommand read, Func<string, CacheObservation?> observe) { _read=read; _observe=observe; }

    internal static string? NormalizeQuery(string? query)
    {
        if (query is { Length: > 128 }) return null;
        var normalized = (query ?? "").Trim().ToLowerInvariant();
        return QueryPattern.IsMatch(normalized) ? normalized : null;
    }
    internal static bool ValidCursor(string? cursor, string? version) =>
        (string.IsNullOrEmpty(cursor) || NamePattern.IsMatch(cursor)) &&
        (string.IsNullOrEmpty(version) || VersionPattern.IsMatch(version)) &&
        (string.IsNullOrEmpty(cursor) || !string.IsNullOrEmpty(version));

    public async Task<IResult> ReadAsync(string? query, string? after, string? cacheVersion, int? limit, DeploymentMode mode, CancellationToken cancel)
    {
        var normalized=NormalizeQuery(query); var size=limit??DefaultLimit;
        if(normalized is null || size<1 || size>MaxLimit || !ValidCursor(after,cacheVersion))
            return Results.BadRequest(new {error="Invalid package search or page. Use up to 64 package-name characters (letters, digits, +, . or -) and a valid page cursor."});
        if(!OperatingSystem.IsLinux() || !(mode.CanMutate || mode.LabReadOnly)) return Unavailable("Local APT catalogue is unavailable in this environment.");
        if(!await _singleRequest.WaitAsync(0,cancel)) return Results.Conflict(new {error="Another package catalogue read is in progress. Try again shortly."});
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            if(!TryAdmit(Stopwatch.GetTimestamp())) return Results.Json(new {error="Package catalogue read limit reached. Try again in ten seconds."},statusCode:429);
            var config = new List<string>();
            if(await _read("/usr/bin/apt-config",["shell","WF_LISTS","Dir::State::lists/d"],config.Add,4096,timeout.Token)!=0 ||
               ParseListsPath(config) is not string directory || _observe(directory) is not CacheObservation snapshot)
                return Unavailable("Local repository package metadata is unavailable. An administrator must refresh or repair APT outside WallForge.");
            if(!string.IsNullOrEmpty(cacheVersion) && snapshot.Version!=cacheVersion) return Changed();
            var page=new SortedDictionary<string,PackageSummary>(StringComparer.Ordinal);
            string pattern=".*"+normalized.Replace(".", "\\.", StringComparison.Ordinal).Replace("+","\\+",StringComparison.Ordinal);
            int search=await _read("/usr/bin/apt-cache",["-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache=","--names-only","search",pattern],
                line=>CollectPage(page,line,normalized,after??"",size),SearchBudget,timeout.Token);
            if(search!=0) return Unavailable("Local APT catalogue could not be read.");
            bool hasMore=page.Count>size;
            var summaries=page.Values.Take(size).ToArray();
            var policies=new Dictionary<string,PolicyRow>(StringComparer.Ordinal);
            if(summaries.Length>0)
            {
                var policyLines=new List<string>();
                string[] names=summaries.Select(x=>x.Name).ToArray();
                if(await _read("/usr/bin/apt-cache",["-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache=","policy",..names],policyLines.Add,SmallBudget,timeout.Token)!=0)
                    return Unavailable("Local package candidate or installed metadata could not be read.");
                policies=ParsePolicy(policyLines,names);
            }
            var rows=new List<PackageRow>(summaries.Length);
            foreach(var summary in summaries)
            {
                policies.TryGetValue(summary.Name,out var policy);
                var installed=State(policy?.Installed,"installed","not-installed");
                var candidate=State(policy?.Candidate,"available","none");
                var units=new SortedSet<string>(StringComparer.Ordinal);
                bool truncated=false; string evidence="unknown";
                if(installed=="installed")
                {
                    int result=await _read("/usr/bin/dpkg-query",["-L",summary.Name],line=>CollectUnits(units,line,ref truncated),OwnershipBudget,timeout.Token);
                    if(result==0) evidence=units.Count>0?"installed-package-file-list":"no-unit-in-installed-file-list";
                    else {units.Clear();truncated=false;}
                }
                rows.Add(new(summary.Name,summary.Description,installed,Version(policy?.Installed),candidate,Version(policy?.Candidate),
                    mode.CanMutate&&Supported.Contains(summary.Name),evidence,[..units],truncated));
            }
            if(_observe(directory)?.Version!=snapshot.Version) return Changed();
            return Results.Ok(new {query=normalized,limit=size,items=rows,nextCursor=hasMore?summaries[^1].Name:null,
                cacheVersion=snapshot.Version,indexCount=snapshot.IndexCount,oldestIndexUtc=snapshot.OldestIndexUtc,newestIndexUtc=snapshot.NewestIndexUtc,
                observedAtUtc=DateTime.UtcNow,readOnly=true});
        }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
        {return Unavailable("Local package catalogue read failed or exceeded its safety budget. Narrow the search or try again later.");}
        finally{_singleRequest.Release();}
    }

    // Called only while holding the single-reader gate, after admin authorization.
    internal bool TryAdmit(long now)
    {
        while(_recentReads.TryPeek(out var oldest) && now-oldest >= 10*Stopwatch.Frequency) _recentReads.Dequeue();
        if(_recentReads.Count>=12) return false;
        _recentReads.Enqueue(now);return true;
    }

    private static IResult Changed()=>Results.Conflict(new {error="Local package metadata changed while paging. Start a new search.",restart=true});
    private static IResult Unavailable(string error)=>Results.Json(new {error},statusCode:503);
    internal static string? ParseListsPath(IEnumerable<string> lines)
    {
        var line=lines.SingleOrDefault();
        const string prefix="WF_LISTS='";
        if(line is null || !line.StartsWith(prefix,StringComparison.Ordinal) || !line.EndsWith('\'') || line.Length>1024) return null;
        var path=line[prefix.Length..^1];
        return Path.IsPathFullyQualified(path)&&!path.Any(c=>char.IsControl(c)||c=='\'')?path:null;
    }

    internal static CacheObservation? ObserveCache(string directory)
    {
        if(!Directory.Exists(directory)) return null;
        var paths=Directory.EnumerateFiles(directory).Take(2049).ToArray();
        if(paths.Length>2048) return null;
        var entries=paths.Select(p=>new FileInfo(p)).Where(f=>IndexPattern.IsMatch(f.Name))
            .Where(f=>f.Length>0).OrderBy(f=>f.Name,StringComparer.Ordinal).ToArray();
        if(entries.Length==0) return null;
        // File mtimes are repository-index observations, not the last successful apt update.
        var fingerprint=new StringBuilder(directory);
        foreach(var entry in entries) fingerprint.Append('|').Append(entry.Name).Append(':').Append(entry.Length).Append(':').Append(entry.LastWriteTimeUtc.Ticks);
        fingerprint.Append('|').Append(File.GetLastWriteTimeUtc("/var/lib/dpkg/status").Ticks);
        return new(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(fingerprint.ToString()))),
            entries.Min(f=>f.LastWriteTimeUtc),entries.Max(f=>f.LastWriteTimeUtc),entries.Length);
    }

    internal static void CollectPage(SortedDictionary<string,PackageSummary> page,string line,string query,string after,int limit)
    {
        int split=line.IndexOf(" - ",StringComparison.Ordinal);
        if(split<1) return; // bare/virtual names are not concrete described package rows.
        var name=line[..split];
        if(!NamePattern.IsMatch(name)||!name.Contains(query,StringComparison.Ordinal)||StringComparer.Ordinal.Compare(name,after)<=0) return;
        string? description=line[(split+3)..].Trim();
        if(description?.Length>300) description=description[..300];
        if(description is not null && description.Any(char.IsControl)) description=null;
        if(!page.ContainsKey(name)) page.Add(name,new(name,description));
        if(page.Count>limit+1) page.Remove(page.Last().Key);
    }

    internal static Dictionary<string,PolicyRow> ParsePolicy(IEnumerable<string> lines,IEnumerable<string> names)
    {
        var desired=names.ToHashSet(StringComparer.Ordinal);var result=new Dictionary<string,PolicyRow>(StringComparer.Ordinal);
        string? name=null;string installed="",candidate="";
        void Commit(){if(name is not null) result[name]=new(installed,candidate);}
        foreach(var line in lines)
        {
            if(line.Length>1&&!char.IsWhiteSpace(line[0])&&line.EndsWith(':'))
            {Commit();var key=line[..^1];name=desired.Contains(key)?key:null;installed="";candidate="";}
            else if(name is not null)
            {var trimmed=line.Trim();if(trimmed.StartsWith("Installed: ",StringComparison.Ordinal))installed=trimmed[11..];else if(trimmed.StartsWith("Candidate: ",StringComparison.Ordinal))candidate=trimmed[11..];}
        }
        Commit();return result;
    }

    private static string State(string? version,string yes,string no)=>version=="(none)"?no:Version(version) is not null?yes:"unknown";
    private static string? Version(string? value)=>string.IsNullOrWhiteSpace(value)||value=="(none)"||value.Length>180||value.Any(c=>char.IsControl(c)||char.IsWhiteSpace(c))?null:value;

    internal static void CollectUnits(SortedSet<string> units,string path,ref bool truncated)
    {
        if(!(path.StartsWith("/usr/lib/systemd/system/",StringComparison.Ordinal)||path.StartsWith("/lib/systemd/system/",StringComparison.Ordinal)||path.StartsWith("/etc/systemd/system/",StringComparison.Ordinal))) return;
        var name=Path.GetFileName(path);
        if(!ServicePattern.IsMatch(name)||!path.EndsWith("/system/"+name,StringComparison.Ordinal)) return;
        units.Add(name);
        if(units.Count>12){units.Remove(units.Last());truncated=true;}
    }

    internal static async Task<int> RunBoundedAsync(string executable,string[] arguments,Action<string> line,int maxChars,CancellationToken cancel)
    {
        // prlimit confines child address space and CPU. Configuration/query args originate only from fixed internal call sites.
        using var process=new Process{StartInfo=new ProcessStartInfo("/usr/bin/prlimit"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true}};
        foreach(var argument in new[]{"--as=536870912","--cpu=8","--nofile=128","--",executable})process.StartInfo.ArgumentList.Add(argument);
        foreach(var argument in arguments)process.StartInfo.ArgumentList.Add(argument);
        process.StartInfo.Environment.Clear();
        process.StartInfo.Environment["LC_ALL"]="C";process.StartInfo.Environment["PATH"]="/usr/bin:/bin";
        process.StartInfo.Environment["NO_COLOR"]="1";
        if(!process.Start())throw new InvalidOperationException("Could not start read-only APT inspection.");
        try
        {
            bool diagnostic=false;
            await Task.WhenAll(ReadLinesAsync(process.StandardOutput,line,maxChars,cancel),ReadLinesAsync(process.StandardError,text=>{if(!string.IsNullOrWhiteSpace(text))diagnostic=true;},32768,cancel),process.WaitForExitAsync(cancel));
            return process.ExitCode==0&&diagnostic?1:process.ExitCode;
        }
        finally{if(!process.HasExited)process.Kill(entireProcessTree:true);}
    }
    internal static async Task ReadLinesAsync(TextReader reader,Action<string> emit,int maxChars,CancellationToken cancel)
    {
        var buffer=new char[4096];var text=new StringBuilder();int total=0,count;
        while((count=await reader.ReadAsync(buffer.AsMemory(),cancel))>0)
        {
            total+=count;if(total>maxChars)throw new IOException("APT output exceeds the bounded response.");
            for(int i=0;i<count;i++)
            {
                char c=buffer[i];if(c=='\n'){emit(text.ToString().TrimEnd('\r'));text.Clear();}
                else {if(text.Length>=8192)throw new IOException("APT metadata line exceeds the limit.");text.Append(c);}
            }
        }
        if(text.Length>0)emit(text.ToString().TrimEnd('\r'));
    }
}
