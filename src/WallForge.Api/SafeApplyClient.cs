using System.Net.Sockets;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;

namespace WallForge.Api;

/// <summary>Fixed local Unix socket protocol; the API cannot execute write-capable privileged commands.</summary>
public sealed class SafeApplyClient
{
    private readonly string _socketPath;
    private readonly DeploymentMode _mode;
    public SafeApplyClient() : this("/run/wallforge-agent/control.sock", new DeploymentMode(false, false)) {}
    public SafeApplyClient(DeploymentMode mode) : this("/run/wallforge-agent/control.sock", mode) {}
    internal SafeApplyClient(string socketPath) : this(socketPath, new DeploymentMode(false, false)) {}
    internal SafeApplyClient(string socketPath, DeploymentMode mode) { _socketPath = socketPath; _mode = mode; }
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly SemaphoreSlim _singleRequest = new(1,1);

    public async Task<IResult> RequestAsync(object payload, CancellationToken cancel, bool serviceRead = false)
    {
        if (!_mode.CanMutate) return Results.Json(new {error = "This Docker or restricted environment does not support Safe Apply, service/package changes, or journal access."}, statusCode:503);
        if (!OperatingSystem.IsLinux()) return Results.Json(new { error = "The native Safe Apply agent is unavailable." }, statusCode: 503);
        if (!await _singleRequest.WaitAsync(0, cancel)) return Results.Json(new { error = "Another firewall request is in progress." }, statusCode: 409);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            timeout.CancelAfter(TimeSpan.FromSeconds(45));
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(_socketPath), timeout.Token);
            using var stream = new NetworkStream(socket, ownsSocket:false);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
            if (bytes.Length >= 16384) return Results.BadRequest(new { error = "Invalid request size." });
            await stream.WriteAsync(bytes, timeout.Token);
            await stream.WriteAsync("\n"u8.ToArray(), timeout.Token);
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[4096];
            while (true)
            {
                int count = await stream.ReadAsync(chunk, timeout.Token);
                if (count==0) throw new IOException("Truncated agent response.");
                buffer.Write(chunk,0,count);
                if(buffer.Length>524288) throw new IOException("Oversize agent response.");
                if(chunk[count-1]==(byte)'\n') break;
            }
            using var response = JsonDocument.Parse(buffer.ToArray());
            if(response.RootElement.GetProperty("ok").GetBoolean())
                return Results.Json(response.RootElement.GetProperty("data").Clone());
            return Results.Conflict(new {error=response.RootElement.GetProperty("error").GetString()});
        }
        catch (Exception e) when (e is SocketException or IOException or JsonException or KeyNotFoundException or InvalidOperationException or OperationCanceledException)
        {
            return Results.Json(new {error=serviceRead ? "Service or package agent unavailable. Check the installation and agent status; reconnect and inspect the latest job before retrying." : "Safe Apply agent unavailable or response interrupted. Reconnect and check pending change; unconfirmed changes roll back."},statusCode:503);
        }
        finally { _singleRequest.Release(); }
    }
}

public static class SafeApplyEndpoints
{
    public static void Register(RouteGroupBuilder session)
    {
        var services = session.MapGroup("/host/services");
        services.MapGet("/packages", (HttpContext context, AptCatalogueInspector catalogue, DeploymentMode mode, string? q, string? after, string? cacheVersion, int? limit, CancellationToken ct) =>
            Admin(context) ? catalogue.ReadAsync(q,after,cacheVersion,limit,mode,ct) : Task.FromResult<IResult>(Results.Forbid()));
        services.MapGet("/inventory", (HttpContext context, SafeApplyClient agent, LabServiceInspector lab, DeploymentMode mode, CancellationToken ct) =>
            !Admin(context) ? Task.FromResult<IResult>(Results.Forbid()) :
            mode.LabReadOnly ? lab.ReadAsync(ct) : agent.RequestAsync(new {op="services-inventory",actor=context.User.Identity!.Name!},ct,serviceRead:true));
        services.MapGet("/logs", (HttpContext context, SafeApplyClient agent, string unit, CancellationToken ct) =>
            Admin(context) ? agent.RequestAsync(new {op="services-logs",actor=context.User.Identity!.Name!,unit},ct,serviceRead:true) : Task.FromResult<IResult>(Results.Forbid()));
        services.MapPost("/action", async (HttpContext context, IAntiforgery antiforgery, SafeApplyClient agent, ServiceAction action, CancellationToken ct) =>
        {
            if (!Admin(context)) return Results.Forbid();
            if (!await CsrfGuard.ValidAsync(context,antiforgery)) return Results.BadRequest(new {error="Invalid request token."});
            return await agent.RequestAsync(new {op="services-action",actor=context.User.Identity!.Name!,unit=action.Unit,action=action.Action,acknowledged=action.Acknowledged},ct);
        });
        // Package transactions share the fixed privileged socket, role checks and CSRF.
        // The root agent independently resolves candidates and stores actor-bound plans/jobs.
        var packages = session.MapGroup("/host/packages");
        packages.MapGet("/upgradable", (HttpContext context, SafeApplyClient agent, string? q, int? limit, int? offset, CancellationToken ct) =>
        {
            if (!Admin(context)) return Task.FromResult<IResult>(Results.Forbid());
            if ((q?.Length??0)>64 || limit is <1 or >100 || offset is <0 or >10000)
                return Task.FromResult<IResult>(Results.BadRequest(new {error="Invalid package list query."}));
            return agent.RequestAsync(new {op="packages-upgradable",actor=context.User.Identity!.Name!,q=q??"",limit=limit??20,offset=offset??0},ct,serviceRead:true);
        });
        packages.MapPost("/plan", async (HttpContext context, IAntiforgery antiforgery, SafeApplyClient agent, JsonElement request, CancellationToken ct) =>
        {
            if (!Admin(context)) return Results.Forbid();
            if (!await CsrfGuard.ValidAsync(context,antiforgery)) return Results.BadRequest(new {error="Invalid request token."});
            return await agent.RequestAsync(new {op="packages-plan",actor=context.User.Identity!.Name!,request},ct,serviceRead:true);
        });
        packages.MapPost("/confirm", async (HttpContext context, IAntiforgery antiforgery, SafeApplyClient agent, PackagePlanToken input, AuditStore audit, CancellationToken ct) =>
        {
            if (!Admin(context)) return Results.Forbid();
            if (!await CsrfGuard.ValidAsync(context,antiforgery)) return Results.BadRequest(new {error="Invalid request token."});
            if(!ValidPackageId(input.PlanId)) return Results.BadRequest(new {error="Invalid package plan ID."});
            audit.Record("package-transaction-confirm-requested",context.User.Identity!.Name!);
            return await agent.RequestAsync(new {op="packages-confirm",actor=context.User.Identity!.Name!,planId=input.PlanId},ct,serviceRead:true);
        });
        packages.MapGet("/job", (HttpContext context, SafeApplyClient agent, string? jobId, CancellationToken ct) =>
        {
            if (!Admin(context)) return Task.FromResult<IResult>(Results.Forbid());
            if(jobId is not null && !ValidPackageId(jobId))
                return Task.FromResult<IResult>(Results.BadRequest(new {error="Invalid package job ID."}));
            return agent.RequestAsync(new {op="packages-job",actor=context.User.Identity!.Name!,jobId},ct,serviceRead:true);
        });
        var firewall = session.MapGroup("/host/firewall/changes");
        firewall.MapGet("/pending", (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
            Admin(context) ? agent.RequestAsync(new {op="status",actor=context.User.Identity!.Name!},ct) : Task.FromResult<IResult>(Results.Forbid()));
        firewall.MapGet("/history", (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
            Admin(context) ? agent.RequestAsync(new {op="history",actor=context.User.Identity!.Name!},ct) : Task.FromResult<IResult>(Results.Forbid()));
        firewall.MapPost("/preview", async (HttpContext context, IAntiforgery antiforgery, SafeApplyClient agent, JsonElement change, CancellationToken ct) =>
        {
            if (!Admin(context)) return Results.Forbid();
            if (!await CsrfGuard.ValidAsync(context,antiforgery)) return Results.BadRequest(new {error="Invalid request token."});
            return await agent.RequestAsync(new {op="preview",actor=context.User.Identity!.Name!,change},ct);
        });
        foreach (var operation in new[]{"apply","confirm","rollback"})
        {
            var op = operation;
            firewall.MapPost("/"+op, async (HttpContext context, IAntiforgery antiforgery, SafeApplyClient agent, ChangeToken input, AuditStore audit, CancellationToken ct) =>
            {
                if (!Admin(context)) return Results.Forbid();
                if (!await CsrfGuard.ValidAsync(context,antiforgery)) return Results.BadRequest(new {error="Invalid request token."});
                if(input.ChangeId is null || input.ChangeId.Length!=48 || !input.ChangeId.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
                    return Results.BadRequest(new {error="Invalid changeset ID."});
                audit.Record("safe-apply-"+op+"-requested",context.User.Identity!.Name!);
                return await agent.RequestAsync(new {op,actor=context.User.Identity!.Name!,changeId=input.ChangeId},ct);
            });
        }
    }
    private static bool Admin(HttpContext context) => context.Items.TryGetValue("wallforge-role",out var role) && role is "admin";
    private static bool ValidPackageId(string? value) => value is {Length:48} && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public sealed record PackagePlanToken(string? PlanId);
    public sealed record ServiceAction(string? Unit,string? Action,bool Acknowledged);
    public sealed record ChangeToken(string? ChangeId);
}
