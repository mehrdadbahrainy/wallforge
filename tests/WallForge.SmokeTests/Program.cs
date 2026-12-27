using Microsoft.Extensions.DependencyInjection;
using WallForge.Api;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.AspNetCore.Hosting;
using System.Diagnostics;
using System.Text.Json;
var count = 0;
void Verify(bool condition, string message)
{
    if (!condition) throw new Exception("FAILED: " + message);
    Console.WriteLine("PASS: " + message);
    count++;
}

var metadataNow = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
Microsoft.AspNetCore.Authentication.AuthenticationProperties Ticket(DateTimeOffset? issued, DateTimeOffset? expires) =>
    new() { IssuedUtc = issued, ExpiresUtc = expires };
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", null, metadataNow) is null, "session metadata rejects missing ticket");
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(null, metadataNow.AddMinutes(1)), metadataNow) is null, "session metadata requires issue time");
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(metadataNow, null), metadataNow) is null, "session metadata requires expiry");
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(metadataNow.AddSeconds(1), metadataNow.AddMinutes(1)), metadataNow) is null, "session metadata rejects future issue");
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(metadataNow.AddMinutes(-20), metadataNow), metadataNow) is null, "session expiry exact boundary");
Verify(SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(metadataNow, metadataNow.AddMinutes(21)), metadataNow) is null, "session lifetime cannot exceed fixed policy");
var metadata = SessionMetadata.FromTicket("fixture", "viewer", "native", Ticket(metadataNow, metadataNow.AddMinutes(20)), metadataNow);
Verify(metadata is not null && metadata.ExpiresAtUtc - metadata.IssuedAtUtc == TimeSpan.FromMinutes(20), "session metadata preserves fixed policy");

if (args.Contains("--platform-coverage"))
{
    Verify(!DeploymentMode.HasLabAttestation("unused-fixture"), "Windows never accepts a Linux Docker attestation");
    var status = await new UfwInspector().GetStatusAsync(CancellationToken.None);
    Verify(!OperatingSystem.IsLinux() && !status.Available && status.Status == "unsupported", "unsupported operating system returns safe firewall result");
    Verify(!await new PamAuthenticator().AuthenticateAsync("alex", "test-only", CancellationToken.None), "unsupported operating system rejects PAM");
    Verify(await new SafeApplyClient().RequestAsync(new {op="status"},CancellationToken.None) is IStatusCodeHttpResult {StatusCode:503},"unsupported operating system rejects Safe Apply");
    await AptCatalogueTests.UnsupportedAsync(Verify);
    await HostOverviewTests.RunAsync(Verify);
    return;
}
if(args.Contains("--host-overview-only")){await HostOverviewTests.RunAsync(Verify);return;}
if(args.Contains("--agent-response-only")){await AgentResponseTests.RunAsync(Verify);await AgentResponseTests.MeasureAllocationAsync(Verify);return;}
if(!args.Contains("--managed-heap")){await AptCatalogueTests.RunAsync(Verify);await AgentResponseTests.RunAsync(Verify);await HostOverviewTests.RunAsync(Verify);}
if(args.Contains("--apt-catalogue-only"))return;
Verify(new DeploymentMode(true,true).LabReadOnly && !new DeploymentMode(true,true).Native, "explicit Docker lab mode");
Verify(!new DeploymentMode(true,false).LabReadOnly && !new DeploymentMode(true,false).Native, "Docker without explicit opt-in restricted");
Verify(!new DeploymentMode(false,true).LabReadOnly && !new DeploymentMode(false,true).Native, "lab flag on native restricted instead of enabling mutation");
Verify(new DeploymentMode(false,false).Native, "native deployment unchanged");
Verify(new DeploymentMode(true,false,true,true).CanMutate && !new DeploymentMode(true,false,true,true).Native, "attested writable Docker lab");
Verify(!new DeploymentMode(true,false,true,false).CanMutate, "unattested Docker write flag denied");
Verify(!new DeploymentMode(true,true,true,true).CanMutate, "conflicting Docker flags denied");
Verify(!new DeploymentMode(false,false,true,true).CanMutate, "native write lab flag denied");

Verify(DeploymentMode.Detect("1").Name is "docker-lab" or "restricted", "opt-in never selects native mode");
if (OperatingSystem.IsLinux())
{
    var attestationFixture = Path.Combine(Path.GetTempPath(), "wf-marker-" + Guid.NewGuid().ToString("N"));
    try
    {
        Verify(!DeploymentMode.HasLabAttestation(attestationFixture),"missing Docker attestation denied");
        File.WriteAllText(attestationFixture,$"wallforge-docker-writable-v1 {Environment.MachineName}\n");
        File.SetUnixFileMode(attestationFixture,UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Verify(!DeploymentMode.HasLabAttestation(attestationFixture),"mutable Docker attestation denied");
        File.SetUnixFileMode(attestationFixture,UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        Verify(DeploymentMode.HasLabAttestation(attestationFixture),"exact immutable attestation accepted");
        File.SetUnixFileMode(attestationFixture,UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.WriteAllText(attestationFixture,$"wallforge-docker-writable-v1 {Environment.MachineName}\r\n");
        File.SetUnixFileMode(attestationFixture,UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        Verify(!DeploymentMode.HasLabAttestation(attestationFixture),"CRLF Docker attestation denied");
    }
    finally { File.Delete(attestationFixture); }
}
var labUnits = LabServiceInspector.ParseUnits("nginx.service enabled enabled\nssh.service disabled enabled\nmalformed\n", "nginx.service loaded active running description\ntransient.service loaded inactive dead description\nmalformed\n");
Verify(labUnits.Length==3 && labUnits.Any(x=>x.Unit=="nginx.service" && x.Active=="active" && x.Boot=="enabled") && labUnits.Any(x=>x.Unit=="ssh.service" && x.Active=="unknown") && labUnits.Any(x=>x.Unit=="transient.service" && x.Boot=="unknown") && labUnits.All(x=>x.Actions.Length==0), "real unit file/runtime merge, no fabricated state or actions");
Verify(LabServiceInspector.ParseUnits("", "").Length==0, "valid empty inventory distinct from unavailable");
try { _=LabServiceInspector.ParseUnits(string.Join('\n',Enumerable.Range(0,1501).Select(i=>$"fixture{i}.service enabled")), ""); throw new Exception("Expected bounded unit failure"); }
catch(IOException){ Verify(true,"unit count bounded"); }
var installedPackage=LabServiceInspector.ParsePackage("ufw","ufw.service",(0,"ii \t1.2\n"),(0,"Candidate: 1.3\n"));
Verify(installedPackage.Installed=="1.2" && installedPackage.Candidate=="1.3" && installedPackage.Job.Length==0,"actual installed/candidate package metadata");
Verify(LabServiceInspector.ParsePackage("nginx","nginx.service",(1,""),(0,"")).Installed=="(none)","missing package correctly identified");
Verify(LabServiceInspector.ParsePackage("nginx","nginx.service",(0,"rc \t1.0"),(1,"")).Installed.StartsWith("not installed",StringComparison.Ordinal),"removed package is not shown as installed");
Verify(LabServiceInspector.ParsePackage("nginx","nginx.service",(2,""),(1,"")).Candidate.StartsWith("unknown",StringComparison.Ordinal),"unknown APT metadata not fabricated");
Verify(LabServiceInspector.ParsePackage("nginx","nginx.service",(0,"malformed"),(0,"")).Installed=="unknown","malformed dpkg metadata not fabricated");
Verify(await LabServiceInspector.ReadBoundedAsync(new StringReader("test"),CancellationToken.None)=="test","bounded output reader");
try{_=await LabServiceInspector.ReadBoundedAsync(new StringReader(new string('x',256*1024+1)),CancellationToken.None);throw new Exception("Expected bounded output failure");}catch(IOException){Verify(true,"oversized output rejected");}
if (OperatingSystem.IsLinux())
{
    var cmd=await LabServiceInspector.RunFixedAsync("/usr/bin/printf",["test"],CancellationToken.None);
    Verify(cmd.ExitCode==0 && cmd.Output=="test","unprivileged process reader");
    using var cts=new CancellationTokenSource(100);
    try{_=await LabServiceInspector.RunFixedAsync("/usr/bin/sleep",["10"],cts.Token);throw new Exception("Expected cancellation");}catch(OperationCanceledException){Verify(true,"inspection process terminated on deadline");}
}
var labRead = new LabServiceInspector((path, argv, ct)=>Task.FromResult(path.EndsWith("systemctl",StringComparison.Ordinal) ?
    (0,argv[0]=="list-unit-files"?"nginx.service enabled":"nginx.service loaded active running") :
    path.EndsWith("dpkg-query",StringComparison.Ordinal)?(0,"ii \t1.2"):(0,"Candidate: 1.3")));
var labResult=await labRead.ReadAsync(CancellationToken.None);
Verify(labResult is IStatusCodeHttpResult {StatusCode:200},"read-only inventory result");
Verify(labResult is IValueHttpResult, "lab result carries actual data");
var badLab=new LabServiceInspector((_,_,_)=>Task.FromResult((1,"")));
Verify(await badLab.ReadAsync(CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"missing systemd fails honestly");
var brokenLab=new LabServiceInspector((_,_,_)=>throw new IOException("fixture"));
Verify(await brokenLab.ReadAsync(CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"inspection failure fails honestly");
var blockedRead=new TaskCompletionSource<(int,string)>(TaskCreationOptions.RunContinuationsAsynchronously);
var busyLab=new LabServiceInspector((_,_,_)=>blockedRead.Task);
var firstRead=busyLab.ReadAsync(CancellationToken.None);
Verify(await busyLab.ReadAsync(CancellationToken.None) is IStatusCodeHttpResult{StatusCode:409},"concurrent inventory bounded");
blockedRead.SetResult((1,""));await firstRead;
var restrictedAgent=new SafeApplyClient("/nonexistent-test-socket",new DeploymentMode(true,true));
Verify(await restrictedAgent.RequestAsync(new{op="apply"},CancellationToken.None) is IStatusCodeHttpResult{StatusCode:503},"Docker cannot contact mutation agent");
Verify(!LinuxUserNames.IsValid("root"), "root is denied");
Verify(!LinuxUserNames.IsValid("bad;command"), "command-like usernames rejected");
Verify(LinuxUserNames.IsValid("admin-user"), "regular username accepted");
Verify(LocalAccountStore.ParseUser("alex:x:1001:1001:Alex:/home/alex:/bin/bash")?.UserName == "alex", "parse local passwd entry");
Verify(LocalAccountStore.ParseUser("bad:x:notnum:1001::/:/bin/sh") is null, "reject invalid UID");
Verify(LocalAccountStore.ParseGroup("wallforge-admin:x:1988:alex")?.Members.SequenceEqual(["alex"]) == true, "parse local group entry");
Verify(LinuxUserNames.IsValid(new string('a', 31) + "$"), "32-byte machine username accepted");
Verify(!LinuxUserNames.IsValid(new string('a', 32) + "$"), "33-byte machine username rejected consistently with PAM helper");
Verify(!LinuxUserNames.IsValid("alex\n"), "username with trailing newline rejected");
var temp = Path.Combine(Path.GetTempPath(), "wf-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(temp);
try
{
    var passwd = Path.Combine(temp, "passwd"); var group = Path.Combine(temp, "group");
    File.WriteAllText(passwd, "root:x:0:0:root:/root:/bin/bash\nalex:x:1001:1001::/home/alex:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n");
    File.WriteAllText(group, "root:x:0:\nwallforge-admin:x:1988:alex\nwallforge-viewer:x:1989:bob\n");
    var store = new LocalAccountStore(passwd, group);
    Verify(store.GetRole("alex") == "admin", "admin membership grants admin");
    Verify(store.GetRole("bob") == "viewer", "viewer membership grants read-only");
    Verify(store.GetRole("root") is null, "root cannot become an application admin");
    Verify(store.GetRole("unlisted") is null, "unlisted user denied");
    File.WriteAllText(group, "wallforge-viewer:x:1989:bob\n");
    Verify(store.GetRole("alex") is null, "removed group membership revokes access immediately");
}
finally { Directory.Delete(temp, true); }
var ufw = UfwInspector.Parse("Status: active\n\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 80/tcp DENY IN Anywhere\n");
Verify(ufw.Available && ufw.Status == "active", "parse UFW active state");
Verify(ufw.Rules.Length == 2, "parse UFW numbered rules");
Verify(UfwInspector.Parse("garbage").Available == false, "bad UFW output fails closed");
Verify(!LinuxUserNames.IsValid(""), "empty username rejected");
Verify(!LinuxUserNames.IsValid("alex smith"), "whitespace username rejected");
Verify(!LinuxUserNames.IsValid("../alex"), "path-like username rejected");
Verify(LocalAccountStore.ParseUser("short:x:1001") is null, "truncated passwd rejected");
Verify(LocalAccountStore.ParseGroup("short:x") is null, "truncated group rejected");
Verify(LocalAccountStore.ParseGroup("bad:x:notnum:alex") is null, "invalid group GID rejected");
Verify(UfwInspector.Parse("Status: inactive").Available && UfwInspector.Parse("Status: inactive").Rules.Length == 0, "inactive firewall with no rules");
Verify(!UfwInspector.Parse("Status: unexpected").Available, "unknown firewall state fails closed");
Verify(UfwInspector.Parse("STATUS: ACTIVE\r\n[ 1] 443/tcp (v6) ALLOW IN Anywhere (v6)\r\n").Rules.Length == 1, "IPv6 and CRLF firewall output");
Verify(UfwInspector.Parse("Status: active\n[ malformed\n").Rules.Length == 0, "incomplete numbered rule ignored");
// Resolve the repository explicitly: this project does not require a solution file.
DirectoryInfo? repo = new DirectoryInfo(AppContext.BaseDirectory);
while (repo is not null && !File.Exists(Path.Combine(repo.FullName, "src", "WallForge.Api", "WallForge.Api.csproj")))
    repo = repo.Parent;
if (repo is null) throw new InvalidOperationException("WallForge source root not found.");
var apiRoot = Path.Combine(repo.FullName, "src", "WallForge.Api");
Environment.SetEnvironmentVariable("ASPNETCORE_TEST_CONTENTROOT_WALLFORGE_API", apiRoot);
Environment.SetEnvironmentVariable("DOTNET_TEST_CONTENTROOT_WALLFORGE_API", apiRoot);
if(args.Contains("--managed-heap"))
{
    // In-process real ASP.NET request pipeline; managed retention isolated from native RSS test.
    var dir=Path.Combine(Path.GetTempPath(),"wf-memory-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(dir);
    try
    {
        var passwd=Path.Combine(dir,"passwd");var group=Path.Combine(dir,"group");
        File.WriteAllText(passwd,string.Join('\n',Enumerable.Range(0,100).Select(i=>$"wf{i}:x:{1000+i}:{1000+i}::/home/wf{i}:/bin/bash")));
        File.WriteAllText(group,"wallforge-admin:x:1988:wf0\n"+string.Join('\n',Enumerable.Range(1,49).Select(i=>$"group{i}:x:{2000+i}:wf{i}")));
        using var rootFactory=new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
        using var factory=rootFactory.WithWebHostBuilder(builder=>builder.ConfigureServices(services=>services.AddSingleton(new LocalAccountStore(passwd,group))).ConfigureLogging(logging=>logging.ClearProviders()));
        using var client=factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions{BaseAddress=new Uri("https://localhost"),AllowAutoRedirect=false,HandleCookies=false});
        var options=factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>().Get("WallForgeCookie");
        var identity=new System.Security.Claims.ClaimsIdentity(new[]{new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name,"wf0")},"WallForgeCookie");
        var props=new Microsoft.AspNetCore.Authentication.AuthenticationProperties{IssuedUtc=DateTimeOffset.UtcNow,ExpiresUtc=DateTimeOffset.UtcNow.AddMinutes(10)};
        client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie","__Host-wallforge-session="+options.TicketDataFormat.Protect(new Microsoft.AspNetCore.Authentication.AuthenticationTicket(new System.Security.Claims.ClaimsPrincipal(identity),props,"WallForgeCookie")));
        var routes=new[]{"/api/health","/api/auth/me","/api/host/users","/api/audit"};
        var samples=new List<(int Wave,long Retained,long Heap,long Private,long Working)>();var times=new List<double>();
        using var process=Process.GetCurrentProcess();
        for(int wave=0;wave<7;wave++)
        {
            for(int i=0;i<100;i++) foreach(var route in routes)
            {
                var start=Stopwatch.GetTimestamp();using var response=await client.GetAsync(route);
                response.EnsureSuccessStatusCode();_ = await response.Content.ReadAsByteArrayAsync();
                if(wave>0)times.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            }
            GC.Collect(2,GCCollectionMode.Forced,blocking:true,compacting:true);GC.WaitForPendingFinalizers();GC.Collect(2,GCCollectionMode.Forced,blocking:true,compacting:true);
            process.Refresh();samples.Add((wave,GC.GetTotalMemory(false),GC.GetGCMemoryInfo().HeapSizeBytes,process.PrivateMemorySize64,process.WorkingSet64));
        }
        var sorted=times.Order().ToArray();var p95=sorted[(int)Math.Ceiling(sorted.Length*0.95)-1];
        var report=new{description="ASP.NET HTTPS TestServer with 100 synthetic users and 50 groups, 7 waves x 400 requests, first wave warmup, two full compacting GCs after each wave; native guest PSS/private dirty measured separately",measuredRequests=times.Count,p95Ms=p95,samples=samples.Select(x=>new{wave=x.Wave,managedRetainedBytes=x.Retained,managedHeapBytes=x.Heap,privateBytes=x.Private,workingSetBytes=x.Working})};
        var output=JsonSerializer.Serialize(report,new JsonSerializerOptions{WriteIndented=true});Console.WriteLine(output);File.WriteAllText("managed-heap-report.json",output);
        Verify(samples[^1].Retained-samples[1].Retained<4*1024*1024,"managed retained bytes remain bounded after forced GC");
        Verify(samples.Skip(1).Take(3).Average(x=>x.Retained)+2*1024*1024>samples.TakeLast(3).Average(x=>x.Retained),"managed retained trend stays within 2 MiB budget");
        Verify(samples[^1].Retained < 12*1024*1024,"absolute managed retained memory within 12 MiB budget");
        Verify(p95<100,"in-process authenticated API p95 within 100ms budget");
    }
    finally{Directory.Delete(dir,true);}return;
}
using (var factory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>())
using (var client = factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
{
    BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false
}))
{
    var health = await client.GetAsync("/api/health");
    Verify(health.StatusCode == System.Net.HttpStatusCode.OK, "HTTPS health endpoint");
    Verify(health.Headers.CacheControl?.NoStore == true, "API health no-store");
    foreach (var route in new[] { "/api/auth/me", "/api/host/firewall", "/api/host/overview", "/api/host/users", "/api/audit", "/api/host/firewall/changes/pending", "/api/host/firewall/changes/history", "/api/host/services/inventory", "/api/host/services/logs?unit=ufw.service" })
    {
        var response = await client.GetAsync(route);
        Verify(response.StatusCode == System.Net.HttpStatusCode.Unauthorized, "anonymous rejected: " + route);
        Verify(response.Headers.CacheControl?.NoStore == true, "protected response no-store: " + route);
    }
    var unknown = await client.GetAsync("/api/not-a-real-endpoint");
    Verify(unknown.StatusCode == System.Net.HttpStatusCode.NotFound, "unknown API returns 404");
    using var invalid = new System.Net.Http.StringContent("{\"userName\":\"root\",\"password\":\"invalid\"}", System.Text.Encoding.UTF8, "application/json");
    var missingCsrf = await client.PostAsync("/api/auth/login", invalid);
    Verify(missingCsrf.StatusCode == System.Net.HttpStatusCode.BadRequest, "login without CSRF rejected");
    var csrf = await client.GetAsync("/api/auth/csrf");
    Verify(csrf.StatusCode == System.Net.HttpStatusCode.OK, "HTTPS CSRF endpoint");
    using var json = System.Text.Json.JsonDocument.Parse(await csrf.Content.ReadAsStringAsync());
    var token = json.RootElement.GetProperty("token").GetString();
    Verify(!string.IsNullOrEmpty(token), "CSRF token issued");
    client.DefaultRequestHeaders.Add("X-WallForge-CSRF", token!);
    foreach (var name in new[] { "root", "", "bad;name" })
    {
        using var body = new System.Net.Http.StringContent(System.Text.Json.JsonSerializer.Serialize(new { userName = name, password = "invalid" }), System.Text.Encoding.UTF8, "application/json");
        var response = await client.PostAsync("/api/auth/login", body);
        Verify(response.StatusCode == System.Net.HttpStatusCode.BadRequest, "invalid login input rejected: " + name);
    }
    using var noPassword = new System.Net.Http.StringContent("{\"userName\":\"alex\",\"password\":\"\"}", System.Text.Encoding.UTF8, "application/json");
    Verify((await client.PostAsync("/api/auth/login", noPassword)).StatusCode == System.Net.HttpStatusCode.BadRequest, "empty password rejected");
    using var limited = new System.Net.Http.StringContent("{\"userName\":\"root\",\"password\":\"invalid\"}", System.Text.Encoding.UTF8, "application/json");
    Verify((await client.PostAsync("/api/auth/login", limited)).StatusCode == System.Net.HttpStatusCode.TooManyRequests, "login rate limit enforced");
}
// Docker admin can read only the fixed local inventory; viewer/anonymous are denied and
// even a valid authenticated CSRF token cannot access the native agent.
var dockerFixture=Path.Combine(Path.GetTempPath(),"wf-docker-http-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(dockerFixture);
try
{
    var p=Path.Combine(dockerFixture,"passwd");var g=Path.Combine(dockerFixture,"group");
    File.WriteAllText(p,"alex:x:1001:1001::/home/alex:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n");
    File.WriteAllText(g,"wallforge-admin:x:1988:alex\nwallforge-viewer:x:1989:bob\n");
    using var rootFactory=new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
    using var factory=rootFactory.WithWebHostBuilder(builder=>builder.ConfigureServices(services=>{services.AddSingleton(new LocalAccountStore(p,g));services.AddSingleton(new DeploymentMode(true,true));services.AddSingleton(labRead);services.AddSingleton(AptCatalogueTests.Fixture());}));
    using var dockerClient=factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions{BaseAddress=new Uri("https://localhost"),AllowAutoRedirect=false,HandleCookies=false});
    var options=factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>().Get("WallForgeCookie");
    string CookieFor(string name)
    {
        var ident=new System.Security.Claims.ClaimsIdentity(new[]{new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name,name)},"WallForgeCookie");
        var props=new Microsoft.AspNetCore.Authentication.AuthenticationProperties{IssuedUtc=DateTimeOffset.UtcNow,ExpiresUtc=DateTimeOffset.UtcNow.AddMinutes(5)};
        return "__Host-wallforge-session="+options.TicketDataFormat.Protect(new Microsoft.AspNetCore.Authentication.AuthenticationTicket(new System.Security.Claims.ClaimsPrincipal(ident),props,"WallForgeCookie"));
    }
    async Task<HttpResponseMessage> DockerSend(string route,string name,HttpMethod? method=null,string? body=null,string? extraCookie=null,string? csrf=null)
    {
        using var request=new HttpRequestMessage(method??HttpMethod.Get,route);request.Headers.TryAddWithoutValidation("Cookie",CookieFor(name)+(extraCookie is null?"":"; "+extraCookie));
        if(body is not null)request.Content=new StringContent(body,System.Text.Encoding.UTF8,"application/json");
        if(csrf is not null)request.Headers.Add("X-WallForge-CSRF",csrf);
        return await dockerClient.SendAsync(request);
    }
    using var catAnon=await dockerClient.GetAsync("/api/host/services/packages");Verify(catAnon.StatusCode==System.Net.HttpStatusCode.Unauthorized,"APT catalogue denies anonymous");
    using var catViewer=await DockerSend("/api/host/services/packages","bob");Verify(catViewer.StatusCode==System.Net.HttpStatusCode.Forbidden,"APT catalogue denies viewer");
    using var catAdmin=await DockerSend("/api/host/services/packages?q=nginx&limit=1","alex");Verify(catAdmin.IsSuccessStatusCode,"APT catalogue authenticated admin");
    using var catJson=JsonDocument.Parse(await catAdmin.Content.ReadAsStringAsync());Verify(catJson.RootElement.GetProperty("items")[0].GetProperty("name").GetString()=="nginx"&&!catJson.RootElement.GetProperty("items")[0].GetProperty("installationSupported").GetBoolean(),"Docker catalogue actual contract and no install support");
    using var catBad=await DockerSend("/api/host/services/packages?q=%3B%20id","alex");Verify(catBad.StatusCode==System.Net.HttpStatusCode.BadRequest,"APT query injection rejected in pipeline");
    using var anon=await dockerClient.GetAsync("/api/host/services/inventory");Verify(anon.StatusCode==System.Net.HttpStatusCode.Unauthorized,"Docker inventory anonymous denied");
    using var viewer=await DockerSend("/api/host/services/inventory","bob");Verify(viewer.StatusCode==System.Net.HttpStatusCode.Forbidden,"Docker inventory viewer denied");
    using var me=await DockerSend("/api/auth/me","alex");using var meJson=JsonDocument.Parse(await me.Content.ReadAsStringAsync());Verify(meJson.RootElement.GetProperty("mode").GetString()=="docker-lab","session accurately reports Docker mode");
    using var inventory=await DockerSend("/api/host/services/inventory","alex");using var inv=JsonDocument.Parse(await inventory.Content.ReadAsStringAsync());Verify(inventory.IsSuccessStatusCode && inv.RootElement.GetProperty("readOnly").GetBoolean() && inv.RootElement.GetProperty("units")[0].GetProperty("unit").GetString()=="nginx.service" && inv.RootElement.GetProperty("units")[0].GetProperty("actions").GetArrayLength()==0,"Docker admin inventory with real-data contract, no actions");
    foreach(var route in new[]{"/api/host/services/logs?unit=ufw.service","/api/host/firewall/changes/pending","/api/host/firewall/changes/history"})
    {using var denied=await DockerSend(route,"alex");Verify(denied.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"Docker privileged endpoint disabled "+route);}
    using(var anonymousRules=await dockerClient.GetAsync("/api/host/firewall/rules"))
        Verify(anonymousRules.StatusCode==System.Net.HttpStatusCode.Unauthorized,"structured firewall rules require session");
    using(var viewerRules=await DockerSend("/api/host/firewall/rules","bob"))
        Verify(viewerRules.StatusCode==System.Net.HttpStatusCode.Forbidden,"structured privileged firewall inventory viewer denied");
    using(var restrictedRules=await DockerSend("/api/host/firewall/rules","alex"))
        Verify(restrictedRules.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"read-only Docker structured firewall inventory unavailable");
    foreach(var route in new[]{"/api/host/packages/upgradable","/api/host/packages/job","/api/host/packages/job?jobId="+new string('a',48),"/api/host/packages/upgradable?q=nginx&limit=1&offset=0"})
    {
        using var anonymousPackage=await dockerClient.GetAsync(route);Verify(anonymousPackage.StatusCode==System.Net.HttpStatusCode.Unauthorized,"package endpoint anonymous denied");
        using var viewerPackage=await DockerSend(route,"bob");Verify(viewerPackage.StatusCode==System.Net.HttpStatusCode.Forbidden,"package endpoint viewer denied");
        using var restrictedPackage=await DockerSend(route,"alex");Verify(restrictedPackage.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"read-only Docker package transaction unavailable");
    }
    foreach(var route in new[]{"/api/host/packages/upgradable?q="+new string('a',65),"/api/host/packages/upgradable?limit=0","/api/host/packages/upgradable?limit=101","/api/host/packages/upgradable?offset=-1","/api/host/packages/upgradable?offset=10001","/api/host/packages/job?jobId=invalid","/api/host/packages/job?jobId="+new string('z',48)})
    {using var invalidPackage=await DockerSend(route,"alex");Verify(invalidPackage.StatusCode==System.Net.HttpStatusCode.BadRequest,"invalid package query rejected");}
    foreach(var (route,body) in new[]{("/api/host/packages/plan","{\"operation\":\"install\",\"selection\":\"selected\",\"packages\":[\"nginx\"]}"),("/api/host/packages/confirm","{\"planId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}")})
    {
        using var deniedViewer=await DockerSend(route,"bob",HttpMethod.Post,body);Verify(deniedViewer.StatusCode==System.Net.HttpStatusCode.Forbidden,"package mutation viewer denied");
        using var deniedCsrf=await DockerSend(route,"alex",HttpMethod.Post,body);Verify(deniedCsrf.StatusCode==System.Net.HttpStatusCode.BadRequest,"package mutation missing CSRF denied");
    }
    using var tokenResponse=await DockerSend("/api/auth/csrf","alex");using var tokenJson=JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());var token=tokenJson.RootElement.GetProperty("token").GetString()!;
    var cookie=tokenResponse.Headers.GetValues("Set-Cookie").First(x=>x.StartsWith("__Host-wallforge-xsrf=",StringComparison.Ordinal)).Split(';')[0];
    foreach(var planId in new string?[]{null,"short",new string('z',48)})
    {
        using var invalidConfirm=await DockerSend("/api/host/packages/confirm","alex",HttpMethod.Post,JsonSerializer.Serialize(new{planId}),cookie,token);
        Verify(invalidConfirm.StatusCode==System.Net.HttpStatusCode.BadRequest,"invalid confirmed package plan ID rejected");
    }
    foreach(var (route,body) in new[]{("/api/host/packages/plan","{\"operation\":\"install\",\"selection\":\"selected\",\"packages\":[\"nginx\"]}"),("/api/host/packages/confirm","{\"planId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}")})
    {
        using var restrictedPackage=await DockerSend(route,"alex",HttpMethod.Post,body,cookie,token);
        Verify(restrictedPackage.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"authenticated read-only package mutation denied");
    }

    foreach(var (route,body) in new[]{("/api/host/services/action","{\"unit\":\"nginx.service\",\"action\":\"start\",\"acknowledged\":true}"),("/api/host/firewall/changes/preview","{}"),("/api/host/firewall/changes/apply","{\"changeId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"),("/api/host/firewall/changes/confirm","{\"changeId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"),("/api/host/firewall/changes/rollback","{\"changeId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}")})
    {
        using var denied=await DockerSend(route,"alex",HttpMethod.Post,body,cookie,token);
        Verify(denied.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"Docker authenticated CSRF mutation denied "+route);
    }
}
finally {Directory.Delete(dockerFixture,true);}
var fixtureDir = Path.Combine(Path.GetTempPath(), "wf-http-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(fixtureDir);
try
{
    var passwd = Path.Combine(fixtureDir, "passwd");
    var group = Path.Combine(fixtureDir, "group");
    File.WriteAllText(passwd, "alex:x:1001:1001::/home/alex:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n");
    File.WriteAllText(group, "wallforge-admin:x:1988:alex\nwallforge-viewer:x:1989:bob\n");
    using var baseFactory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
    using var host = baseFactory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
        services.AddSingleton(new LocalAccountStore(passwd, group));
        services.AddTransient<Microsoft.AspNetCore.Authentication.IClaimsTransformation, MissingPrimaryIdentityTransformation>();
    }));
    using var client = host.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false
    });
    var options = host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>().Get("WallForgeCookie");
    string Cookie(string name, int minutes = 5)
    {
        var identity = new System.Security.Claims.ClaimsIdentity(
            new[] { new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, name) }, "WallForgeCookie");
        var props = new Microsoft.AspNetCore.Authentication.AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(minutes) };
        return "__Host-wallforge-session=" + options.TicketDataFormat.Protect(new Microsoft.AspNetCore.Authentication.AuthenticationTicket(new System.Security.Claims.ClaimsPrincipal(identity), props, "WallForgeCookie"));
    }
    async Task<HttpResponseMessage> Send(string path, string name, HttpMethod? method = null)
    {
        using var req = new HttpRequestMessage(method ?? HttpMethod.Get, path);
        req.Headers.TryAddWithoutValidation("Cookie", Cookie(name));
        return await client.SendAsync(req);
    }
    using (var malformed = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me"))
    {
        malformed.Headers.TryAddWithoutValidation("Cookie", Cookie("alex", 21));
        using var rejected = await client.SendAsync(malformed);
        Verify(rejected.StatusCode == System.Net.HttpStatusCode.Unauthorized, "me rejects overlong authenticated ticket");
    }
    foreach (var name in new[] { "alex", "bob" })
    {
        using var me = await Send("/api/auth/me", name);
        Verify(me.IsSuccessStatusCode, "authenticated identity: " + name);
        using var body = System.Text.Json.JsonDocument.Parse(await me.Content.ReadAsStringAsync());
        Verify(body.RootElement.GetProperty("role").GetString() == (name == "alex" ? "admin" : "viewer"), "role derived from local membership: " + name);
        using var users = await Send("/api/host/users", name);
        Verify(users.IsSuccessStatusCode, "authenticated inventory: " + name);
        using var audit = await Send("/api/audit", name);
        Verify(audit.StatusCode == (name == "alex" ? System.Net.HttpStatusCode.OK : System.Net.HttpStatusCode.Forbidden), "audit role boundary: " + name);
        using var logout = await Send("/api/auth/logout", name, HttpMethod.Post);
        Verify(logout.StatusCode == System.Net.HttpStatusCode.BadRequest, "authenticated logout requires CSRF: " + name);
    }
    using var overviewAdmin = await Send("/api/host/overview", "alex");
    using var overviewViewer = await Send("/api/host/overview", "bob");
    Verify(overviewAdmin.IsSuccessStatusCode && overviewViewer.IsSuccessStatusCode, "host overview authenticated admin and viewer");
    if (OperatingSystem.IsLinux())
    {
        var sampler = host.Services.GetRequiredService<HostOverviewInspector>();
        var occupying = sampler.SampleAsync(new DeploymentMode(false,false), CancellationToken.None);
        using var busyOverview = await Send("/api/host/overview", "alex");
        Verify((await occupying) is not null && busyOverview.StatusCode == System.Net.HttpStatusCode.TooManyRequests,
            "overview concurrency bound visible through authenticated route");
    }
    using var viewerHistory = await Send("/api/host/firewall/changes/history", "bob");
    Verify(viewerHistory.StatusCode == System.Net.HttpStatusCode.Forbidden, "viewer cannot read persistent firewall audit");
    using var viewerPending = await Send("/api/host/firewall/changes/pending", "bob");
    Verify(viewerPending.StatusCode == System.Net.HttpStatusCode.Forbidden, "viewer cannot read pending changeset");
    foreach(var operation in new[]{"preview","apply","confirm","rollback"})
    {
        foreach(var name in new[]{"alex","bob"})
        {
            using var request = new HttpRequestMessage(HttpMethod.Post,"/api/host/firewall/changes/"+operation);
            request.Headers.TryAddWithoutValidation("Cookie",Cookie(name));
            request.Content = new StringContent("{\"changeId\":\"invalid\"}",System.Text.Encoding.UTF8,"application/json");
            using var result=await client.SendAsync(request);
            Verify(result.StatusCode==(name=="alex"?System.Net.HttpStatusCode.BadRequest:System.Net.HttpStatusCode.Forbidden), "Safe Apply role/CSRF gate: "+operation+" "+name);
        }
    }
    using var firewall = await Send("/api/host/firewall", "alex");
    Verify(firewall.IsSuccessStatusCode, "authenticated read-only firewall endpoint");
    using var snapshot = System.Text.Json.JsonDocument.Parse(await firewall.Content.ReadAsStringAsync());
    Verify(snapshot.RootElement.TryGetProperty("available", out _), "firewall response contract");
    using var revoked = await Send("/api/auth/me", "unknown");
    Verify(revoked.StatusCode == System.Net.HttpStatusCode.Unauthorized, "unknown account ticket revoked");
    using var missingIdentity = await Send("/api/auth/me", "wf-missing-identity-test");
    Verify(missingIdentity.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden, $"authenticated ticket with missing primary identity denied by HTTP pipeline: {(int)missingIdentity.StatusCode}");
    using var identityScope = host.Services.CreateScope();
    var identityContext = new Microsoft.AspNetCore.Http.DefaultHttpContext
    {
        RequestServices = identityScope.ServiceProvider,
        User = new System.Security.Claims.ClaimsPrincipal()
    };
    var invocation = new Microsoft.AspNetCore.Http.DefaultEndpointFilterInvocationContext(identityContext);
    bool nextCalled = false;
    var identityResult = await SessionRoleFilter.InvokeAsync(invocation, _ =>
    {
        nextCalled = true;
        return ValueTask.FromResult<object?>(null);
    });
    Verify(!nextCalled && identityResult is Microsoft.AspNetCore.Http.IStatusCodeHttpResult { StatusCode: 401 }, "session filter independently rejects missing identity before endpoint execution");
    // Exercise authenticated logout with the actual antiforgery cookie and token.
    var sessionCookie = Cookie("alex");
    using var csrfRequest = new HttpRequestMessage(HttpMethod.Get, "/api/auth/csrf");
    csrfRequest.Headers.TryAddWithoutValidation("Cookie", sessionCookie);
    using var csrfResponse = await client.SendAsync(csrfRequest);
    Verify(csrfResponse.IsSuccessStatusCode, "authenticated CSRF issued");
    using var csrfJson = System.Text.Json.JsonDocument.Parse(await csrfResponse.Content.ReadAsStringAsync());
    var csrfToken = csrfJson.RootElement.GetProperty("token").GetString();
    var csrfCookie = csrfResponse.Headers.GetValues("Set-Cookie").First(x => x.StartsWith("__Host-wallforge-xsrf=", StringComparison.Ordinal)).Split(';')[0];
    foreach(var serviceRoute in new[]{"/api/host/services/inventory","/api/host/services/logs?unit=ufw.service"})
    {
        using var v=await Send(serviceRoute,"bob"); Verify(v.StatusCode==System.Net.HttpStatusCode.Forbidden,"service viewer denied");
        using var a=await Send(serviceRoute,"alex"); Verify(a.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"service broker unavailable fails closed");
    }
    foreach(var name in new[]{"alex","bob"})
    {
        using var req=new HttpRequestMessage(HttpMethod.Post,"/api/host/services/action");
        req.Headers.TryAddWithoutValidation("Cookie",Cookie(name));
        req.Content=new StringContent("{\"unit\":\"nginx.service\",\"action\":\"start\",\"acknowledged\":true}",System.Text.Encoding.UTF8,"application/json");
        using var res=await client.SendAsync(req);Verify(res.StatusCode==(name=="alex"?System.Net.HttpStatusCode.BadRequest:System.Net.HttpStatusCode.Forbidden),"service action role/CSRF");
    }
    using(var req=new HttpRequestMessage(HttpMethod.Post,"/api/host/services/action"))
    {
        req.Headers.TryAddWithoutValidation("Cookie",sessionCookie+"; "+csrfCookie);req.Headers.Add("X-WallForge-CSRF",csrfToken!);
        req.Content=new StringContent("{\"unit\":\"nginx.service\",\"action\":\"start\",\"acknowledged\":true}",System.Text.Encoding.UTF8,"application/json");
        using var res=await client.SendAsync(req);Verify(res.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"authorized service mutation reaches unavailable agent");
    }
    using var adminHistory = await Send("/api/host/firewall/changes/history", "alex");
    Verify(adminHistory.StatusCode == System.Net.HttpStatusCode.ServiceUnavailable, "authorized history endpoint fails closed without test agent");
    using var adminPending = await Send("/api/host/firewall/changes/pending", "alex");
    Verify(adminPending.StatusCode == System.Net.HttpStatusCode.ServiceUnavailable, "authorized pending endpoint fails closed without test agent");
    foreach(var operation in new[]{"preview","apply","confirm","rollback"})
    {
        using var request=new HttpRequestMessage(HttpMethod.Post,"/api/host/firewall/changes/"+operation);
        request.Headers.TryAddWithoutValidation("Cookie",sessionCookie+"; "+csrfCookie);
        request.Headers.Add("X-WallForge-CSRF",csrfToken!);
        var payload=operation=="preview"?"{\"operation\":\"create\"}":JsonSerializer.Serialize(new{changeId=new string('a',48)});
        request.Content=new StringContent(payload,System.Text.Encoding.UTF8,"application/json");
        using var response=await client.SendAsync(request);
        Verify(response.StatusCode==System.Net.HttpStatusCode.ServiceUnavailable,"valid CSRF reaches isolated unavailable broker: "+operation);
    }
    using(var request=new HttpRequestMessage(HttpMethod.Post,"/api/host/firewall/changes/apply"))
    {
        request.Headers.TryAddWithoutValidation("Cookie",sessionCookie+"; "+csrfCookie);
        request.Headers.Add("X-WallForge-CSRF",csrfToken!);
        request.Content=new StringContent("{\"changeId\":\"invalid\"}",System.Text.Encoding.UTF8,"application/json");
        using var response=await client.SendAsync(request);
        Verify(response.StatusCode==System.Net.HttpStatusCode.BadRequest,"invalid token rejected even with authorized CSRF");
    }
    using var logoutRequest = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout");
    logoutRequest.Headers.TryAddWithoutValidation("Cookie", sessionCookie + "; " + csrfCookie);
    logoutRequest.Headers.Add("X-WallForge-CSRF", csrfToken!);
    using var logoutResponse = await client.SendAsync(logoutRequest);
    Verify(logoutResponse.StatusCode == System.Net.HttpStatusCode.NoContent, "valid authenticated logout");
    Verify(logoutResponse.Headers.GetValues("Set-Cookie").Any(x => x.StartsWith("__Host-wallforge-session=", StringComparison.Ordinal)), "logout clears session cookie");
    using var deniedLoginClient = host.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
    using var anonymousCsrf = await deniedLoginClient.GetAsync("/api/auth/csrf");
    using var anonymousToken = System.Text.Json.JsonDocument.Parse(await anonymousCsrf.Content.ReadAsStringAsync());
    deniedLoginClient.DefaultRequestHeaders.Add("X-WallForge-CSRF", anonymousToken.RootElement.GetProperty("token").GetString()!);
    using var deniedBody = new System.Net.Http.StringContent(System.Text.Json.JsonSerializer.Serialize(new { userName = "unlisted", password = "test-only" }), System.Text.Encoding.UTF8, "application/json");
    using var deniedResponse = await deniedLoginClient.PostAsync("/api/auth/login", deniedBody);
    Verify(deniedResponse.StatusCode == System.Net.HttpStatusCode.Unauthorized, "valid CSRF but unlisted account denied");
    using var longBody = new System.Net.Http.StringContent(System.Text.Json.JsonSerializer.Serialize(new { userName = "alex", password = new string('x', 1025) }), System.Text.Encoding.UTF8, "application/json");
    Verify((await deniedLoginClient.PostAsync("/api/auth/login", longBody)).StatusCode == System.Net.HttpStatusCode.BadRequest, "oversized password rejected");
    File.WriteAllText(group, "wallforge-viewer:x:1989:bob\n");
    using var removed = await Send("/api/auth/me", "alex");
    Verify(removed.StatusCode == System.Net.HttpStatusCode.Unauthorized, "membership removal revokes authenticated ticket");
}
finally { Directory.Delete(fixtureDir, true); }
var pam = new PamAuthenticator();
foreach (var input in new[] { ("root", "test"), ("bad;name", "test"), ("alex", ""), ("alex", "a\0b"), ("alex", new string('é', 513)) })
    Verify(!await pam.AuthenticateAsync(input.Item1, input.Item2, CancellationToken.None), "PAM rejects invalid input");
var missingStore = new LocalAccountStore(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "passwd"), "/nonexistent/group");
Verify(missingStore.GetRole("alex") is null, "missing account files fail closed");
var insecure = new Microsoft.AspNetCore.Http.DefaultHttpContext();
insecure.Request.Scheme = "http";
Verify(!await CsrfGuard.ValidAsync(insecure, null!), "plain HTTP CSRF rejected before validation");
insecure.Request.Scheme = "https";
insecure.Request.Host = new Microsoft.AspNetCore.Http.HostString("localhost");
insecure.Request.Headers.Origin = "https://other.example";
Verify(!await CsrfGuard.ValidAsync(insecure, null!), "foreign origin CSRF rejected before validation");
// Exercise persistent data protection and the fail-closed PAM process path.
var keys = Path.Combine(Path.GetTempPath(), "wf-keys-" + Guid.NewGuid().ToString("N"));
try
{
    Environment.SetEnvironmentVariable("WALLFORGE_KEYS_DIR", keys);
    using var keyHost = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
    using var keyClient = keyHost.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
    using var keyResponse = await keyClient.GetAsync("/api/auth/csrf");
    Verify(keyResponse.IsSuccessStatusCode, "CSRF with persistent data protection");
    Verify(Directory.Exists(keys) && Directory.GetFiles(keys, "*.xml").Length > 0, "data protection keys persisted");
}
finally
{
    Environment.SetEnvironmentVariable("WALLFORGE_KEYS_DIR", null);
    if (Directory.Exists(keys)) Directory.Delete(keys, true);
}
if (OperatingSystem.IsLinux())
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    Verify(!await new PamAuthenticator().AuthenticateAsync("wf_nonexistent_test_account", "invalid-test-password", deadline.Token), "PAM broker rejects nonexistent account");
}
var brokenDir = Path.Combine(Path.GetTempPath(), "wf-broken-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(brokenDir);
try
{
    using var brokenBase = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
    using var brokenHost = brokenBase.WithWebHostBuilder(b => b.ConfigureServices(s => s.AddSingleton(new LocalAccountStore(brokenDir, brokenDir))));
    using var brokenClient = brokenHost.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
    Verify(new LocalAccountStore(brokenDir, brokenDir).GetRole("alex") is null, "unreadable account inventory fails closed");
    using var cookieRequest = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
    cookieRequest.Headers.TryAddWithoutValidation("Cookie", "__Host-wallforge-session=invalid");
    Verify((await brokenClient.SendAsync(cookieRequest)).StatusCode == System.Net.HttpStatusCode.Unauthorized, "tampered session rejected");
}
finally { Directory.Delete(brokenDir, true); }
using (var faultBase = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>())
using (var faultHost = faultBase.WithWebHostBuilder(b => b.ConfigureServices(s =>
    s.AddSingleton<Microsoft.AspNetCore.Antiforgery.IAntiforgery, ThrowingAntiforgery>())))
using (var faultClient = faultHost.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false }))
{
    using var bad = new System.Net.Http.StringContent("{\"userName\":\"alex\",\"password\":\"test\"}", System.Text.Encoding.UTF8, "application/json");
    Verify((await faultClient.PostAsync("/api/auth/login", bad)).StatusCode == System.Net.HttpStatusCode.BadRequest, "antiforgery validation exception fails closed");
    using var failed = await faultClient.GetAsync("/api/auth/csrf");
    Verify(failed.StatusCode == System.Net.HttpStatusCode.InternalServerError, "unexpected API exception returns 500");
    Verify((await failed.Content.ReadAsStringAsync()).Contains("An unexpected server error occurred."), "exception response uses generic message");
    Verify(!(await failed.Content.ReadAsStringAsync()).Contains("test-only internal detail"), "exception response hides internal details");
}

if (Environment.GetEnvironmentVariable("WF_REAL_PAM_TEST") == "1")
{
    var password = Environment.GetEnvironmentVariable("WF_TEST_PASSWORD") ?? throw new InvalidOperationException("Missing lab password");
    Verify(await pam.AuthenticateAsync("wfcoverage", password, CancellationToken.None), "real PAM accepts lab account");
    Verify(!await pam.AuthenticateAsync("wfcoverage", password + "-wrong", CancellationToken.None), "real PAM rejects wrong password");
    using var realFactory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>();
    using var realClient = realFactory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
    using var tokenResponse = await realClient.GetAsync("/api/auth/csrf");
    using var tokenJson = System.Text.Json.JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
    realClient.DefaultRequestHeaders.Add("X-WallForge-CSRF", tokenJson.RootElement.GetProperty("token").GetString()!);
    using var loginBody = new System.Net.Http.StringContent(System.Text.Json.JsonSerializer.Serialize(new { userName = "wfcoverage", password }), System.Text.Encoding.UTF8, "application/json");
    using var loginResponse = await realClient.PostAsync("/api/auth/login", loginBody);
    Verify(loginResponse.StatusCode == System.Net.HttpStatusCode.OK, "real PAM HTTP login succeeds");
    Verify(loginResponse.Headers.GetValues("Set-Cookie").Any(x => x.StartsWith("__Host-wallforge-session=", StringComparison.Ordinal) && x.Contains("secure", StringComparison.OrdinalIgnoreCase) && x.Contains("httponly", StringComparison.OrdinalIgnoreCase)), "real login issues secure session");
    using var loginJson = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
    using var me = await realClient.GetAsync("/api/auth/me");
    Verify(me.IsSuccessStatusCode, "real login session accepted");
    using var meJson = System.Text.Json.JsonDocument.Parse(await me.Content.ReadAsStringAsync());
    Verify(meJson.RootElement.GetProperty("role").GetString() == "admin", "real account role is admin");
    var loginExpiry = loginJson.RootElement.GetProperty("expiresAtUtc").GetDateTimeOffset();
    Verify(loginExpiry - loginJson.RootElement.GetProperty("issuedAtUtc").GetDateTimeOffset() == TimeSpan.FromMinutes(20), "real login advertises fixed maximum lifetime");
    Verify(meJson.RootElement.GetProperty("expiresAtUtc").GetDateTimeOffset() == loginExpiry &&
        meJson.RootElement.GetProperty("issuedAtUtc").GetDateTimeOffset() == loginJson.RootElement.GetProperty("issuedAtUtc").GetDateTimeOffset(), "real me retains ticket timestamps");
    Verify(!me.Headers.Contains("Set-Cookie") && me.Headers.CacheControl?.NoStore == true, "me neither renews nor caches session");
    using var laterMe = await realClient.GetAsync("/api/auth/me");
    using var laterJson = JsonDocument.Parse(await laterMe.Content.ReadAsStringAsync());
    Verify(laterJson.RootElement.GetProperty("expiresAtUtc").GetDateTimeOffset() == loginExpiry && !laterMe.Headers.Contains("Set-Cookie"), "repeated me does not slide expiry");
    var snapshot = await new UfwInspector().GetStatusAsync(CancellationToken.None);
    Verify(snapshot.Available, "real UFW status read succeeds");
    Verify(snapshot.Status == "active" || snapshot.Status == "inactive", "real UFW status recognized");
    using var cancelled = new CancellationTokenSource();
    cancelled.Cancel();
    Verify(!await pam.AuthenticateAsync("wfcoverage", password, cancelled.Token), "cancelled PAM fails closed");
}

if (!OperatingSystem.IsLinux())
{
    var unsupported = await new UfwInspector().GetStatusAsync(CancellationToken.None);
    Verify(!unsupported.Available && unsupported.Status == "unsupported", "non Linux firewall inspection fails closed");
    Verify(!await pam.AuthenticateAsync("alex", "test-only", CancellationToken.None), "non Linux PAM fails closed");
}
if (OperatingSystem.IsLinux())
{
    using var cancelledFirewall = new CancellationTokenSource();
    cancelledFirewall.Cancel();
    bool propagated = false;
    try { await new UfwInspector().GetStatusAsync(cancelledFirewall.Token); }
    catch (OperationCanceledException) { propagated = true; }
    Verify(propagated, "caller cancellation of UFW inspection propagates");
}
Verify(!LinuxUserNames.IsValid(null), "null username rejected");
Verify(!LinuxUserNames.IsValid("Alex"), "uppercase username rejected");
Verify(!LinuxUserNames.IsValid("a$b"), "embedded machine account suffix rejected");

foreach (var failure in new Exception[] { new IOException("private"), new System.ComponentModel.Win32Exception(13), new InvalidOperationException("private") })
{
    if (!OperatingSystem.IsLinux()) break;
    var unavailable = await UfwInspector.GetStatusCoreAsync(_ => Task.FromException<(int,string)>(failure), CancellationToken.None);
    Verify(!unavailable.Available && unavailable.Error == "The read-only firewall inspector is unavailable.", "UFW process failure sanitized: " + failure.GetType().Name);
}
if (OperatingSystem.IsLinux())
{
    var denied = await UfwInspector.GetStatusCoreAsync(_ => Task.FromResult((1,"private")), CancellationToken.None);
    Verify(!denied.Available && denied.Error!.Contains("sudoers"), "UFW nonzero exit fails closed");
    var timedOut = await UfwInspector.GetStatusCoreAsync(_ => Task.FromException<(int,string)>(new OperationCanceledException()), CancellationToken.None);
    Verify(!timedOut.Available && timedOut.Error == "Firewall inspection timed out.", "UFW internal timeout fails closed");
    using var cancellation = new CancellationTokenSource();
    cancellation.Cancel();
    bool propagated = false;
    try { await UfwInspector.GetStatusCoreAsync(_ => Task.FromCanceled<(int,string)>(cancellation.Token), cancellation.Token); }
    catch (OperationCanceledException) { propagated = true; }
    Verify(propagated, "UFW external cancellation not mistaken for timeout");
}
foreach (var failure in new Exception[] { new InvalidOperationException(), new System.ComponentModel.Win32Exception(13), new AggregateException(new System.ComponentModel.Win32Exception(13), new InvalidOperationException()) })
{
    PamAuthenticator.CleanupProcess(() => throw failure);
    Verify(true, "PAM cleanup safely tolerates " + failure.GetType().Name);
}
bool unexpectedPropagated = false;
try { PamAuthenticator.CleanupProcess(() => throw new AggregateException(new IOException("unexpected"))); }
catch (AggregateException) { unexpectedPropagated = true; }
Verify(unexpectedPropagated, "unexpected PAM cleanup errors not suppressed");
bool killed = false;
PamAuthenticator.CleanupProcess(() => killed = true);
Verify(killed, "PAM cleanup invokes supplied termination action");

var boundedAudit = new AuditStore(Microsoft.Extensions.Logging.Abstractions.NullLogger<AuditStore>.Instance);
for (var index = 0; index < 300; index++) boundedAudit.Record("test", index.ToString());
var recentBounded = boundedAudit.Recent();
Verify(recentBounded.Length == 250 && recentBounded[0].Actor == "299" && recentBounded[^1].Actor == "50", "audit retention bounds and reverse chronology");
using (var httpFactory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>())
using (var httpClient = httpFactory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false }))
{
    using var insecureCsrf = await httpClient.GetAsync("/api/auth/csrf");
    Verify(insecureCsrf.StatusCode == System.Net.HttpStatusCode.Forbidden || insecureCsrf.StatusCode == System.Net.HttpStatusCode.TemporaryRedirect || insecureCsrf.StatusCode == System.Net.HttpStatusCode.PermanentRedirect, "HTTP never issues CSRF token");
}

using (var ipFactory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<global::LoginRequest>())
{
    for (var i = 0; i < 6; i++)
    {
        var ctx = await ipFactory.Server.SendAsync(context =>
        {
            context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.0.2.10");
            context.Request.Scheme = "https";
            context.Request.Host = new Microsoft.AspNetCore.Http.HostString("localhost");
            context.Request.Method = "GET";
            context.Request.Path = "/api/auth/csrf";
        });
        Verify(ctx.Response.StatusCode == 200, "CSRF permits explicit client IP");
    }
    for (var i = 0; i < 6; i++)
    {
        var ctx = await ipFactory.Server.SendAsync(context =>
        {
            context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.0.2.10");
            context.Request.Scheme = "https";
            context.Request.Host = new Microsoft.AspNetCore.Http.HostString("localhost");
            context.Request.Method = "POST";
            context.Request.Path = "/api/auth/login";
            var bytes = System.Text.Encoding.UTF8.GetBytes("{\"userName\":\"alex\",\"password\":\"test-only\"}");
            context.Request.ContentType = "application/json";
            context.Request.ContentLength = bytes.Length;
            context.Request.Body = new MemoryStream(bytes);
            context.Features.Set<Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature>(new TestRequestBodyDetection());
        });
        Verify(ctx.Response.StatusCode == (i == 5 ? 429 : 400), $"login rate limit partitions explicit client IP, attempt {i + 1}, status {ctx.Response.StatusCode}");
    }
}

if (OperatingSystem.IsLinux())
{
    Verify(!await PamAuthenticator.AuthenticateCoreAsync("alex", "test-only", CancellationToken.None, process =>
    {
        Verify(process.StartInfo.FileName == "/usr/bin/sudo" && process.StartInfo.ArgumentList.SequenceEqual(new[]{"-n","/usr/local/libexec/wallforge-pam-auth"}) && !process.StartInfo.UseShellExecute, "PAM fixed command unchanged");
        return false;
    }), "PAM process start refusal denies authentication");
    var refused = await UfwInspector.GetStatusCoreAsync(token => UfwInspector.RunCommandCoreAsync(token, process =>
    {
        Verify(process.StartInfo.FileName == "/usr/bin/sudo" && process.StartInfo.ArgumentList.SequenceEqual(new[]{"-n","/usr/bin/timeout","--signal=TERM","--kill-after=1s","6s","/usr/sbin/ufw","status","numbered"}) && !process.StartInfo.UseShellExecute, "UFW fixed read-only command unchanged");
        return false;
    }), CancellationToken.None);
    Verify(!refused.Available && refused.Status == "unavailable", "UFW process start refusal returns unavailable");
}
if(OperatingSystem.IsLinux())
{
    var path=Path.Combine(Path.GetTempPath(),"wf-socket-"+Guid.NewGuid().ToString("N"));
    using var listener=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
    listener.Bind(new UnixDomainSocketEndPoint(path));listener.Listen(4);
    var broker=new SafeApplyClient(path);
    try
    {
        async Task<IResult> Exchange(string response)
        {
            var request=broker.RequestAsync(new {op="status",actor="alice"},CancellationToken.None);
            using var peer=await listener.AcceptAsync();
            using var stream=new NetworkStream(peer,false);
            using var reader=new StreamReader(stream);
            var line=await reader.ReadLineAsync();
            Verify(line=="{\"op\":\"status\",\"actor\":\"alice\"}","fixed local agent JSON protocol");
            await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(response));
            peer.Shutdown(SocketShutdown.Send);
            return await request;
        }
        var stateResult=await AgentResponseTests.ExecuteAsync(await Exchange("{\"ok\":true,\"data\":{\"pending\":false}}\n"));
        using(var state=JsonDocument.Parse(stateResult.Body)) Verify(stateResult.Status==200&&!state.RootElement.GetProperty("pending").GetBoolean(),"agent success response parsed and rendered as owned JSON");
        Verify(await Exchange("{\"ok\":false,\"error\":\"conflict\"}\n") is IStatusCodeHttpResult {StatusCode:409},"agent conflict translated safely");
        Verify(await Exchange("invalid\n") is IStatusCodeHttpResult {StatusCode:503},"invalid agent JSON fails closed");
        Verify(await Exchange("{}\n") is IStatusCodeHttpResult {StatusCode:503},"missing agent protocol fields fail closed");
        Verify(await Exchange("partial") is IStatusCodeHttpResult {StatusCode:503},"truncated agent protocol fails closed");
        var first=broker.RequestAsync(new {op="status",actor="alice"},CancellationToken.None);
        using(var peer=await listener.AcceptAsync())
        {
            Verify(await broker.RequestAsync(new {op="status",actor="bob"},CancellationToken.None) is IStatusCodeHttpResult {StatusCode:409},"parallel broker requests are bounded");
            peer.Shutdown(SocketShutdown.Both);
        }
        Verify(await first is IStatusCodeHttpResult {StatusCode:503},"interrupted broker request fails closed");
        using(var cancel=new CancellationTokenSource())
        {
            var cancelled=broker.RequestAsync(new{op="status",actor="alice"},cancel.Token,true);
            using(var peer=await listener.AcceptAsync()) {cancel.Cancel();Verify(await cancelled is IStatusCodeHttpResult{StatusCode:503},"cancelled in-flight service read fails closed and releases semaphore");}
        }
        var largeOwned=await AgentResponseTests.ExecuteAsync(await Exchange("{\"ok\":true,\"data\":\""+new string('x',65536)+"\"}\n"));
        using(var largeDoc=JsonDocument.Parse(largeOwned.Body)) Verify(largeOwned.Status==200&&largeDoc.RootElement.GetString()!.Length==65536,"large actual socket response survives pooling and HTTP serialization");
        var large=broker.RequestAsync(new {large=new string('x',17000)},CancellationToken.None);
        using(var peer=await listener.AcceptAsync()) Verify(await large is IStatusCodeHttpResult {StatusCode:400},"oversize broker payload rejected");
    }
    finally {listener.Dispose();File.Delete(path);}
    Verify(await broker.RequestAsync(new {op="status"},CancellationToken.None) is IStatusCodeHttpResult {StatusCode:503},"unavailable local agent fails closed");
}
Console.WriteLine($"{count} WallForge smoke tests passed.");

sealed class ThrowingAntiforgery : Microsoft.AspNetCore.Antiforgery.IAntiforgery
{
    public Microsoft.AspNetCore.Antiforgery.AntiforgeryTokenSet GetAndStoreTokens(Microsoft.AspNetCore.Http.HttpContext context) => throw new InvalidOperationException("test-only internal detail");
    public Microsoft.AspNetCore.Antiforgery.AntiforgeryTokenSet GetTokens(Microsoft.AspNetCore.Http.HttpContext context) => throw new NotSupportedException();
    public Task<bool> IsRequestValidAsync(Microsoft.AspNetCore.Http.HttpContext context) => throw new Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException("test-only internal detail");
    public Task ValidateRequestAsync(Microsoft.AspNetCore.Http.HttpContext context) => throw new Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException("test-only internal detail");
    public void SetCookieTokenAndHeader(Microsoft.AspNetCore.Http.HttpContext context) => throw new NotSupportedException();
}

sealed class TestRequestBodyDetection : Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature
{
    public bool CanHaveBody => true;
}

sealed class MissingPrimaryIdentityTransformation : Microsoft.AspNetCore.Authentication.IClaimsTransformation
{
    public Task<System.Security.Claims.ClaimsPrincipal> TransformAsync(System.Security.Claims.ClaimsPrincipal principal)
        => Task.FromResult<System.Security.Claims.ClaimsPrincipal>(principal.Identity?.Name == "wf-missing-identity-test"
            ? new MissingPrimaryIdentityPrincipal(principal) : principal);
}

sealed class MissingPrimaryIdentityPrincipal(System.Security.Claims.ClaimsPrincipal principal) : System.Security.Claims.ClaimsPrincipal(principal.Identities)
{
    public override System.Security.Principal.IIdentity? Identity => null;
}
