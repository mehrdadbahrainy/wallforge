using System.Buffers;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using System.Security.Claims;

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
    private static readonly byte[] Newline = "\n"u8.ToArray();
    internal const int MaxResponseBytes = 524288;
    internal const int FrameworkResponseBytes = 32768;
    private readonly SemaphoreSlim _singleRequest = new(1,1);

    public async Task<IResult> RequestAsync(object payload, CancellationToken cancel, bool serviceRead = false, bool frameworkRead = false)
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
            await stream.WriteAsync(Newline, timeout.Token);
            return await ReadResponseAsync(stream, timeout.Token, frameworkRead:frameworkRead);
        }
        catch (Exception e) when (e is SocketException or IOException or JsonException or KeyNotFoundException or InvalidOperationException or OperationCanceledException)
        {
            return Results.Json(new {error=serviceRead ? "Service or package agent unavailable. Check the installation and agent status; reconnect and inspect the latest job before retrying." : "Safe Apply agent unavailable or response interrupted. Reconnect and check pending change; unconfirmed changes roll back."},statusCode:503);
        }
        finally { _singleRequest.Release(); }
    }

    // Only the existing fixed agent response is accepted. The pooled buffer never escapes this method;
    // validate JSON and produce independently owned response bytes before disposing the document/returning the buffer.
    internal static async Task<IResult> ReadResponseAsync(Stream stream, CancellationToken cancel, ArrayPool<byte>? arrayPool=null, bool frameworkRead=false)
    {
        int limit=frameworkRead?FrameworkResponseBytes:MaxResponseBytes;
        var pool=arrayPool??ArrayPool<byte>.Shared;
        byte[] buffer=pool.Rent(4096);
        int length=0;
        try
        {
            while(true)
            {
                if(length==limit) throw new IOException("Oversize agent response.");
                if(length==buffer.Length)
                {
                    var next=pool.Rent(Math.Min(limit,buffer.Length*2));
                    buffer.AsSpan(0,length).CopyTo(next);
                    pool.Return(buffer,clearArray:true);
                    buffer=next;
                }
                int count=await stream.ReadAsync(buffer.AsMemory(length,Math.Min(buffer.Length-length,limit-length)),cancel);
                if(count==0) throw new IOException("Truncated agent response.");
                length+=count;
                if(buffer[length-1]==(byte)'\n') break;
            }
            using var response=JsonDocument.Parse(buffer.AsMemory(0,length));
            if(response.RootElement.GetProperty("ok").GetBoolean())
            {
                // Independent owned bytes; no JsonElement.Clone or mutable pooled data crosses the HTTP boundary.
                byte[] data=JsonSerializer.SerializeToUtf8Bytes(response.RootElement.GetProperty("data"),JsonOptions);
                return Results.Bytes(data,"application/json; charset=utf-8");
            }
            return Results.Conflict(new {error=response.RootElement.GetProperty("error").GetString()});
        }
        finally {pool.Return(buffer,clearArray:true);}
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
        session.MapGet("/host/firewall/rules", (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
            Admin(context) ? agent.RequestAsync(new {op="firewall-rules",actor=context.User.Identity!.Name!},ct) : Task.FromResult<IResult>(Results.Forbid()));
        session.MapGet("/host/firewall/framework-provenance", async (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
        {
            if (!Admin(context)) return Results.Forbid();
            if (context.Request.Query.Count != 0) return Results.BadRequest(new {error="Framework provenance accepts no query parameters."});
            var result=await agent.RequestAsync(new {op="firewall-framework-provenance",actor=context.User.Identity!.Name!},ct,frameworkRead:true);
            // Revalidate the original cookie lease at actual result execution,
            // after the root agent's independent post-read account/role check.
            return (IResult)new FrameworkDelivery(result);
        });
        session.MapGet("/host/firewall/status-details", (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
        {
            if (!Admin(context)) return Task.FromResult<IResult>(Results.Forbid());
            if (context.Request.Query.Count != 0) return Task.FromResult<IResult>(Results.BadRequest(new {error="Status details accepts no query parameters."}));
            return agent.RequestAsync(new {op="firewall-status-details",actor=context.User.Identity!.Name!},ct);
        });
        session.MapGet("/host/firewall/application-profiles", (HttpContext context, SafeApplyClient agent, CancellationToken ct) =>
        {
            if (!Admin(context)) return Task.FromResult<IResult>(Results.Forbid());
            if (context.Request.Query.Count != 0) return Task.FromResult<IResult>(Results.BadRequest(new {error="The application profile catalogue accepts no query parameters."}));
            return agent.RequestAsync(new {op="firewall-application-profiles",actor=context.User.Identity!.Name!},ct);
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
    private sealed class FrameworkDelivery(IResult payload) : IResult
    {
        public async Task ExecuteAsync(HttpContext context)
        {
            var ticket=await context.AuthenticateAsync("WallForgeCookie");
            var registry=context.RequestServices.GetRequiredService<SessionRegistry>();
            var accounts=context.RequestServices.GetRequiredService<LocalAccountStore>();
            var result=AuthorizeFrameworkDelivery(context.User,ticket.Properties,registry,accounts.GetRole,payload);
            await result.ExecuteAsync(context);
        }
    }

    internal static IResult AuthorizeFrameworkDelivery(ClaimsPrincipal principal, AuthenticationProperties? ticket,
        SessionRegistry registry, Func<string?,string?> roleLookup, IResult payload)
    {
        if(registry.Read(principal,ticket) is not { } lease) return Results.Unauthorized();
        var role=roleLookup(lease.Name);
        if(role is null)
        {
            registry.RevokeUser(lease.Name);
            return Results.Unauthorized();
        }
        // Role lookup is independent of the earlier filter and cannot extend
        // the idle deadline. Logout/expiry during the read cannot deliver data.
        if(registry.Read(principal,ticket) is null) return Results.Unauthorized();
        return role=="admin"?payload:Results.Forbid();
    }

    private static bool Admin(HttpContext context) => context.Items.TryGetValue("wallforge-role",out var role) && role is "admin";
    private static bool ValidPackageId(string? value) => value is {Length:48} && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public sealed record PackagePlanToken(string? PlanId);
    public sealed record ServiceAction(string? Unit,string? Action,bool Acknowledged);
    public sealed record ChangeToken(string? ChangeId);
}
