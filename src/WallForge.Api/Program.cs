using System.Security.Claims;
using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.DataProtection;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using WallForge.Api;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 64 * 1024);
var keyDirectory = builder.Configuration["WALLFORGE_KEYS_DIR"];
if (!string.IsNullOrWhiteSpace(keyDirectory))
{
    Directory.CreateDirectory(keyDirectory);
    builder.Services.AddDataProtection()
        .SetApplicationName("WallForge")
        .PersistKeysToFileSystem(new DirectoryInfo(keyDirectory));
}
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownProxies.Add(IPAddress.Loopback);
    options.KnownProxies.Add(IPAddress.IPv6Loopback);
});
builder.Services.AddSingleton<LocalAccountStore>();
builder.Services.AddSingleton<PamAuthenticator>();
builder.Services.AddSingleton<IAccountStatusVerifier>(services => services.GetRequiredService<PamAuthenticator>());
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<SessionRegistry>();
builder.Services.AddSingleton<UfwInspector>();
builder.Services.AddSingleton<HostOverviewInspector>();
builder.Services.AddSingleton<StorageInspector>();
builder.Services.AddSingleton(DeploymentMode.Detect(builder.Configuration["WALLFORGE_DOCKER_LAB_READONLY"], builder.Configuration["WALLFORGE_DOCKER_LAB_WRITABLE"]));
builder.Services.AddSingleton<LabServiceInspector>();
builder.Services.AddSingleton<AptCatalogueInspector>();
builder.Services.AddSingleton<SafeApplyClient>();
builder.Services.AddSingleton<AuditStore>();
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-WallForge-CSRF";
    options.Cookie.Name = "__Host-wallforge-xsrf";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.Path = "/";
});
builder.Services.AddAuthentication("WallForgeCookie").AddCookie("WallForgeCookie", options =>
{
    options.Cookie.Name = "__Host-wallforge-session";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.Path = "/";
    options.SlidingExpiration = false;
    options.ExpireTimeSpan = SessionRegistry.AbsoluteLifetime;
    options.Events.OnValidatePrincipal = context =>
    {
        var registry = context.HttpContext.RequestServices.GetRequiredService<SessionRegistry>();
        if (registry.Read(context.Principal, context.Properties) is null) context.RejectPrincipal();
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToLogin = context => { context.Response.StatusCode = 401; return Task.CompletedTask; };
    options.Events.OnRedirectToAccessDenied = context => { context.Response.StatusCode = 403; return Task.CompletedTask; };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("csrf", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30, Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0, AutoReplenishment = true
        }));
    options.AddPolicy("login", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 5, Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0, AutoReplenishment = true
        }));
});
var app = builder.Build();
app.UseForwardedHeaders();
// Host inventory and authentication responses must not survive in browser/proxy caches.
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api"))
        context.Response.Headers.CacheControl = "no-store";
    await next(context);
});
app.UseExceptionHandler(handler =>
{
    handler.Run(async context =>
    {
        context.Response.StatusCode = 500;
        await context.Response.WriteAsJsonAsync(new { error = "An unexpected server error occurred." });
    });
});
app.UseHsts();
app.UseHttpsRedirection();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

var buildAssembly = typeof(DeploymentMode).Assembly;
var buildInfo = buildAssembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute),false)
    .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion;
var buildSource = buildInfo?.Split('+').LastOrDefault();
if (buildSource is null || buildSource.Length != 40 || !buildSource.All(c => char.IsAsciiHexDigit(c))) buildSource = null;
app.MapGet("/api/health", () => Results.Ok(new { status = "ok", version = buildAssembly.GetName().Version?.ToString(3) ?? "unknown", channel = "versioned-build", sourceCommit = buildSource }));

app.MapGet("/api/auth/csrf", async (HttpContext context, IAntiforgery antiforgery, SessionRegistry registry) =>
{
    if (!context.Request.IsHttps) return Results.StatusCode(StatusCodes.Status403Forbidden);
    // The label describes this request's validated cookie identity, never
    // authenticates by itself. A stale tab must not accept another lease's CSRF.
    var ticket = await context.AuthenticateAsync("WallForgeCookie");
    var lease = registry.Read(context.User, ticket.Properties);
    var tokens = antiforgery.GetAndStoreTokens(context);
    context.Response.Headers.CacheControl = "no-store";
    return Results.Ok(new { token = tokens.RequestToken, instance = lease?.Instance });
}).RequireRateLimiting("csrf");

app.MapPost("/api/auth/login", async (
    HttpContext context, LoginRequest input, IAntiforgery antiforgery,
    PamAuthenticator pam, LocalAccountStore accounts, AuditStore audit, DeploymentMode mode, SessionRegistry registry) =>
{
    if (!await CsrfGuard.ValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid request token." });
    if (!LinuxUserNames.IsValid(input.UserName) || string.IsNullOrEmpty(input.Password) || input.Password.Length > 1024)
        return Results.BadRequest(new { error = "Invalid credentials." });
    var role = accounts.GetRole(input.UserName);
    if (role is null || !await pam.AuthenticateAsync(input.UserName, input.Password, context.RequestAborted))
    {
        audit.Record("login-denied", "anonymous");
        return Results.Unauthorized();
    }
    // No stale authenticated cookie survives a successful fresh PAM login.
    var old = await context.AuthenticateAsync("WallForgeCookie");
    registry.Revoke(old.Principal, old.Properties);
    role = accounts.GetRole(input.UserName);
    if (role is null) return Results.Unauthorized();
    var observed = registry.CreateSnapshot(input.UserName);
    if (observed is not { } signedIn) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    await context.SignInAsync("WallForgeCookie", signedIn.Lease.Principal(), signedIn.Lease.Ticket());
    audit.Record("login", input.UserName);
    context.Response.Headers.CacheControl = "no-store";
    return Results.Ok(signedIn.Public(role, mode.Name));
}).RequireRateLimiting("login");

var session = app.MapGroup("/api").RequireAuthorization();
session.AddEndpointFilter(SessionRoleFilter.InvokeAsync);

session.MapGet("/auth/me", async (HttpContext context, DeploymentMode mode, SessionRegistry registry) =>
{
    context.Response.Headers.CacheControl = "no-store";
    var ticket = await context.AuthenticateAsync("WallForgeCookie");
    var observed = registry.ReadSnapshot(context.User, ticket.Properties);
    return observed is { } current ? Results.Ok(current.Public((string)context.Items["wallforge-role"]!, mode.Name)) : Results.Unauthorized();
});

session.MapPost("/auth/renew", async (HttpContext context, SessionActionRequest? input, IAntiforgery antiforgery, DeploymentMode mode, SessionRegistry registry) =>
{
    if (!await CsrfGuard.ValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid request token." });
    var ticket = await context.AuthenticateAsync("WallForgeCookie");
    if (input?.Instance is not { Length: 32 }) return Results.BadRequest(new { error = "Expected session instance." });
    if (registry.RenewSnapshot(context.User, ticket.Properties, input.Instance) is not { } renewed) return Results.Unauthorized();
    // Cookie stays bound to its original handle and absolute ticket lifetime.
    await context.SignInAsync("WallForgeCookie", renewed.Lease.Principal(), renewed.Lease.Ticket());
    return Results.Ok(renewed.Public((string)context.Items["wallforge-role"]!, mode.Name));
});

// Logout only reduces authority. It requires the same live registry-bound
// cookie and CSRF, but may revoke its own lease even while the PAM account
// broker is unavailable. No host endpoint bypasses SessionRoleFilter.
app.MapPost("/api/auth/logout", async (HttpContext context, SessionActionRequest? input, IAntiforgery antiforgery, AuditStore audit, SessionRegistry registry) =>
{
    if (!await CsrfGuard.ValidAsync(context, antiforgery))
        return Results.BadRequest(new { error = "Invalid request token." });
    var ticket = await context.AuthenticateAsync("WallForgeCookie");
    if (input?.Instance is not { Length: 32 }) return Results.BadRequest(new { error = "Expected session instance." });
    var lease = registry.Read(context.User, ticket.Properties);
    if (lease is null || lease.Instance != input.Instance) return Results.Unauthorized();
    registry.Revoke(context.User, ticket.Properties);
    audit.Record("logout", lease.Name);
    await context.SignOutAsync("WallForgeCookie");
    return Results.NoContent();
}).RequireAuthorization();

session.MapGet("/host/overview", async (HostOverviewInspector overview, DeploymentMode mode, CancellationToken ct) =>
{
    var sample = await overview.SampleAsync(mode, ct);
    return sample is null ? Results.StatusCode(429) : Results.Ok(sample);
});

session.MapGet("/host/storage", async (HttpContext context, StorageInspector storage, DeploymentMode mode, CancellationToken ct) =>
{
    context.Response.Headers.CacheControl = "no-store";
    if (context.Request.QueryString.HasValue) return Results.BadRequest();
    var snapshot = await storage.SampleAsync(mode, ct);
    return snapshot is null ? Results.StatusCode(429) : Results.Ok(snapshot);
});

session.MapGet("/host/firewall", async (HttpContext context, UfwInspector ufw, AuditStore audit, CancellationToken ct) =>
{
    audit.Record("read-firewall", context.User.Identity!.Name!);
    return Results.Ok(await ufw.GetStatusAsync(ct));
});

session.MapGet("/host/users", (HttpContext context, LocalAccountStore accounts, AuditStore audit) =>
{
    audit.Record("read-users", context.User.Identity!.Name!);
    return Results.Ok(accounts.GetInventory());
});

session.MapGet("/audit", (HttpContext context, AuditStore audit) =>
{
    if ((string)context.Items["wallforge-role"]! != "admin") return Results.Forbid();
    return Results.Ok(audit.Recent());
});

SafeApplyEndpoints.Register(session);

// Keep unknown API routes out of the Angular SPA fallback.
app.MapGet("/api/{**path}", () => Results.NotFound(new { error = "API endpoint not found." }));
app.MapFallbackToFile("index.html");
app.Run();

public sealed record LoginRequest(string UserName, string Password);
public sealed record SessionActionRequest(string? Instance);
public sealed record UserSession(string UserName, string Role, string Mode, DateTimeOffset IssuedAtUtc, DateTimeOffset ExpiresAtUtc, DateTimeOffset AbsoluteExpiresAtUtc, DateTimeOffset ServerTimeUtc, string Instance);
public partial class Program { }
