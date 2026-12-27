using Microsoft.AspNetCore.Http;
using System.Diagnostics;
using System.Text.Json;
using WallForge.Api;

internal static class AptCatalogueTests
{
    internal static readonly string CacheId=new('a',64);
    private static readonly AptCatalogueInspector.CacheObservation Snapshot=new(CacheId,DateTime.UnixEpoch,DateTime.UnixEpoch,2);
    internal static AptCatalogueInspector Fixture()=>new(FixtureRead,_=>Snapshot);
    private static Task<int> FixtureRead(string path,string[] args,Action<string> emit,int max,CancellationToken cancel)
    {
        if(path.EndsWith("apt-config",StringComparison.Ordinal)){emit("WF_LISTS='/var/lib/apt/lists/'");return Task.FromResult(0);}
        if(args.Contains("search"))
        {
            foreach(var l in new[]{"ufw - Firewall", "virtual", "nginx - HTTP server","alpha - Example", "bad;name - no", "nginx - duplicate", "zeta - Unknown version"})emit(l);
        }
        else if(args.Contains("policy"))
        {
            foreach(var n in args.SkipWhile(x=>x!="policy").Skip(1))
            {
                emit(n+":");
                if(n=="nginx"){emit(" Installed: (none)");emit(" Candidate: 1.24.0-2");}
                else if(n=="ufw"){emit(" Installed: 0.36.2");emit(" Candidate: 0.36.2");}
                else if(n=="alpha"){emit(" Installed: 1.0");emit(" Candidate: (none)");}
            }
        }
        else if(path.EndsWith("dpkg-query",StringComparison.Ordinal))
        {
            if(args[^1]=="alpha")return Task.FromResult(0);
            for(int i=0;i<13;i++)emit("/lib/systemd/system/ufw"+i+".service");
            emit("/lib/systemd/system/multi-user.target.wants/not-owned.service");
            emit("/tmp/arbitrary.service");
        }
        return Task.FromResult(0);
    }
    private static JsonDocument AsJson(IResult result)=>JsonDocument.Parse(JsonSerializer.Serialize(((IValueHttpResult)result).Value,new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    internal static async Task UnsupportedAsync(Action<bool,string> verify)
    {
        verify(await Fixture().ReadAsync("",null,null,null,new DeploymentMode(false,false),CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"non-Linux APT catalogue unavailable");
    }
    internal static async Task RunAsync(Action<bool,string> verify)
    {
        var native=new DeploymentMode(false,false);var lab=new DeploymentMode(true,true);var restricted=new DeploymentMode(true,false);
        verify(AptCatalogueInspector.NormalizeQuery("  NGinX+ . ") is null,"non-package characters rejected");
        verify(AptCatalogueInspector.NormalizeQuery("  NGinX+ .".Replace(" ",""))=="nginx+.","package query normalized");
        verify(AptCatalogueInspector.NormalizeQuery(new string('x',129)) is null,"oversized query rejected");
        verify(AptCatalogueInspector.NormalizeQuery(new string('x',65)) is null,"normalized query bound");
        verify(!AptCatalogueInspector.ValidCursor("nginx",null)&&!AptCatalogueInspector.ValidCursor(";id",CacheId)&&!AptCatalogueInspector.ValidCursor("nginx","bad"),"cursor and generation validation");
        var cat=Fixture();
        verify(await cat.ReadAsync(".*",null,null,20,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:400},"regex injection rejected");
        verify(await cat.ReadAsync("",null,null,26,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:400},"page size bound");
        verify(await cat.ReadAsync("",null,null,0,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:400},"zero page size rejected");
        verify(await new AptCatalogueInspector().ReadAsync("",null,null,20,restricted,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"restricted deployment cannot catalogue");
        using var first=AsJson(await cat.ReadAsync("",null,null,2,native,CancellationToken.None));
        var page=first.RootElement;var items=page.GetProperty("items");
        verify(items.GetArrayLength()==2&&items[0].GetProperty("name").GetString()=="alpha"&&items[1].GetProperty("name").GetString()=="nginx"&&page.GetProperty("nextCursor").GetString()=="nginx","stable sorted bounded first page");
        verify(items[0].GetProperty("installedState").GetString()=="installed"&&items[0].GetProperty("candidateState").GetString()=="none"&&items[0].GetProperty("serviceEvidence").GetString()=="no-unit-in-installed-file-list","installed-only package distinct from repository candidate");
        verify(items[1].GetProperty("installedState").GetString()=="not-installed"&&items[1].GetProperty("candidateVersion").GetString()=="1.24.0-2"&&items[1].GetProperty("serviceEvidence").GetString()=="unknown"&&items[1].GetProperty("installationSupported").GetBoolean(),"native allowlist separately labelled, unknown candidate service evidence");
        var writable=new DeploymentMode(true,false,true,true);
        using var writablePage=AsJson(await cat.ReadAsync("",null,null,2,writable,CancellationToken.None));
        var writableItems=writablePage.RootElement.GetProperty("items");
        verify(writablePage.RootElement.GetProperty("readOnly").GetBoolean()&&writableItems[1].GetProperty("name").GetString()=="nginx"&&writableItems[1].GetProperty("installationSupported").GetBoolean()&&!writableItems[0].GetProperty("installationSupported").GetBoolean(),"attested writable catalogue stays read-only and labels only existing allowlist");
        foreach(var denied in new[]{new DeploymentMode(true,false,true,false),new DeploymentMode(true,true,true,true),new DeploymentMode(false,false,true,true)})
            verify(await cat.ReadAsync("",null,null,20,denied,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"unqualified/conflicting writable flag cannot catalogue");
        using var next=AsJson(await cat.ReadAsync("","nginx",CacheId,2,lab,CancellationToken.None));
        var second=next.RootElement.GetProperty("items");
        verify(second[0].GetProperty("name").GetString()=="ufw"&&second[0].GetProperty("units").GetArrayLength()==12&&second[0].GetProperty("unitsTruncated").GetBoolean()&&second[0].GetProperty("serviceEvidence").GetString()=="installed-package-file-list"&&!second[0].GetProperty("installationSupported").GetBoolean(),"bounded evidenced installed units, Docker remains read-only");
        verify(second[1].GetProperty("installedState").GetString()=="unknown"&&second[1].GetProperty("candidateState").GetString()=="unknown"&&next.RootElement.GetProperty("nextCursor").ValueKind==JsonValueKind.Null,"missing policy unknown not fabricated");
        using var empty=AsJson(await cat.ReadAsync("missing",null,null,null,lab,CancellationToken.None));
        verify(empty.RootElement.GetProperty("items").GetArrayLength()==0,"empty search honest successful response");
        verify(await cat.ReadAsync("","nginx",new string('b',64),1,lab,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:409},"changed cache generation rejected");
        var changedCount=0;var changed=new AptCatalogueInspector(FixtureRead,_=>++changedCount==1?Snapshot:Snapshot with {Version=new string('b',64)});
        verify(await changed.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:409},"changed metadata during query rejected");
        var missing=new AptCatalogueInspector(FixtureRead,_=>null);
        verify(await missing.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"missing cache unavailable, not empty");
        var badConfig=new AptCatalogueInspector((_,_,emit,_,_)=>{emit("not shell format");return Task.FromResult(0);},_=>Snapshot);
        verify(await badConfig.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"malformed config unavailable");
        verify(AptCatalogueInspector.ParseListsPath(["WF_LISTS='relative'"]) is null&&AptCatalogueInspector.ParseListsPath(["WF_LISTS='/unsafe\\'path'"]) is null&&AptCatalogueInspector.ParseListsPath([]) is null,"config path parsing fails closed");
        foreach(var fail in new[]{"apt-config","search","policy"})
        {
            var broken=new AptCatalogueInspector((p,a,e,b,c)=>p.EndsWith(fail,StringComparison.Ordinal)||a.Contains(fail)?Task.FromResult(1):FixtureRead(p,a,e,b,c),_=>Snapshot);
            verify(await broken.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"failed local command unavailable "+fail);
        }
        var ownerFail=new AptCatalogueInspector((p,a,e,b,c)=>p.EndsWith("dpkg-query",StringComparison.Ordinal)?Task.FromResult(1):FixtureRead(p,a,e,b,c),_=>Snapshot);
        using var owner=AsJson(await ownerFail.ReadAsync("ufw",null,null,2,native,CancellationToken.None));
        verify(owner.RootElement.GetProperty("items")[0].GetProperty("serviceEvidence").GetString()=="unknown","failed ownership read is unknown");
        var exploded=new AptCatalogueInspector((_,_,_,_,_)=>throw new IOException("fixture"),_=>Snapshot);
        verify(await exploded.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"inspection failure sanitized");
        string[]? call=null;
        var injection=new AptCatalogueInspector((p,a,e,b,c)=>{if(a.Contains("search"))call=a;return FixtureRead(p,a,e,b,c);},_=>Snapshot);
        await injection.ReadAsync("--help+. ",null,null,1,native,CancellationToken.None);
        verify(call is not null&&call[^1].StartsWith(".*--help",StringComparison.Ordinal)&&call[^1].Contains("\\+\\.",StringComparison.Ordinal),"option-shaped and regex metacharacter query literal only");
        var block=new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var busy=new AptCatalogueInspector((_,_,_,_,_)=>block.Task,_=>Snapshot);var pending=busy.ReadAsync("",null,null,1,native,CancellationToken.None);
        verify(await busy.ReadAsync("",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:409},"single concurrent catalogue search");
        block.SetResult(1);await pending;
        var limited=Fixture();
        for(int i=0;i<12;i++)verify(limited.TryAdmit(100),"fixed rate slot");
        verify(!limited.TryAdmit(100)&&limited.TryAdmit(100+10*Stopwatch.Frequency),"rate resets without unbounded buckets");
        var actualRate=Fixture();for(int i=0;i<12;i++)await actualRate.ReadAsync("missing",null,null,1,native,CancellationToken.None);
        verify(await actualRate.ReadAsync("missing",null,null,1,native,CancellationToken.None) is IStatusCodeHttpResult{StatusCode:429},"rate-limited read returns 429");
        var large=new SortedDictionary<string,AptCatalogueInspector.PackageSummary>(StringComparer.Ordinal);var watch=Stopwatch.StartNew();
        for(int i=199999;i>=0;i--)AptCatalogueInspector.CollectPage(large,$"fixture{i:D6} - representative index","fixture","fixture000040",25);
        verify(large.Count==26&&large.First().Key=="fixture000041"&&large.Last().Key=="fixture000066","200k synthetic package rows keep only page+1 stable results");
        Console.WriteLine($"Catalogue bounded 200k synthetic rows in {watch.ElapsedMilliseconds}ms; retained candidate rows={large.Count} (not native APT timing)");
        var lines=new List<string>();await AptCatalogueInspector.ReadLinesAsync(new StringReader("first\r\nsecond"),lines.Add,32,CancellationToken.None);
        verify(lines.SequenceEqual(["first","second"]),"bounded reader handles newline and final line");
        try{await AptCatalogueInspector.ReadLinesAsync(new StringReader(new string('a',100)),_=>{},10,CancellationToken.None);throw new Exception("Expected output cap");}catch(IOException){verify(true,"aggregate output cap enforced");}
        try{await AptCatalogueInspector.ReadLinesAsync(new StringReader(new string('a',8193)),_=>{},10000,CancellationToken.None);throw new Exception("Expected line cap");}catch(IOException){verify(true,"single metadata line cap enforced");}
        var dir=Path.Combine(Path.GetTempPath(),"wf-apt-cache-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try{
            verify(AptCatalogueInspector.ObserveCache(Path.Combine(dir,"absent")) is null&&AptCatalogueInspector.ObserveCache(dir) is null,"absent and empty package indexes unavailable");
            var file=Path.Combine(dir,"example_Packages.lz4");File.WriteAllText(file,"fixture");
            var observation=AptCatalogueInspector.ObserveCache(dir);File.AppendAllText(file,"data");
            verify(observation is not null&&observation.IndexCount==1&&observation.Version!=AptCatalogueInspector.ObserveCache(dir)?.Version,"snapshot observes present local indexes and changes");
            for(int i=0;i<2049;i++)File.WriteAllText(Path.Combine(dir,"file"+i),"x");
            verify(AptCatalogueInspector.ObserveCache(dir) is null,"oversized index directory fails closed");
        }finally{Directory.Delete(dir,true);}
        if(OperatingSystem.IsLinux())
        {
            var output=new List<string>();verify(await AptCatalogueInspector.RunBoundedAsync("/usr/bin/printf",["test"],output.Add,100,CancellationToken.None)==0&&output.SequenceEqual(["test"]),"bounded unprivileged process reader");
            verify(await AptCatalogueInspector.RunBoundedAsync("/usr/bin/false",[],_=>{},100,CancellationToken.None)!=0,"nonzero command failure");
            verify(await AptCatalogueInspector.RunBoundedAsync("/bin/sh",["-c","printf warning >&2"],_=>{},100,CancellationToken.None)!=0,"stderr diagnostic prevents false empty success");
            using var timeout=new CancellationTokenSource(100);
            try{await AptCatalogueInspector.RunBoundedAsync("/usr/bin/sleep",["10"],_=>{},100,timeout.Token);throw new Exception("Expected cancellation");}catch(OperationCanceledException){verify(true,"catalogue child terminated on timeout");}
        }
    }
}
