using Microsoft.AspNetCore.Authentication;

namespace WallForge.Api;

internal static class SessionRoleFilter
{
    internal static async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var context = invocation.HttpContext;
        var accounts = context.RequestServices.GetRequiredService<LocalAccountStore>();
        var status = context.RequestServices.GetRequiredService<IAccountStatusVerifier>();
        var registry = context.RequestServices.GetRequiredService<SessionRegistry>();
        var name = context.User.Identity?.Name;
        var ticket = await context.AuthenticateAsync("WallForgeCookie");
        if (registry.Read(context.User, ticket.Properties) is null) return Results.Unauthorized();
        var role = accounts.GetRole(name);
        var accountStatus = role is null ? AccountStatus.Inactive : await status.CheckAsync(name!, context.RequestAborted);
        if (accountStatus == AccountStatus.Unavailable)
        {
            context.Response.Headers["X-WallForge-Session-Unverified"] = "1";
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        if (accountStatus == AccountStatus.Inactive)
        {
            if (name is not null) registry.RevokeUser(name);
            await context.SignOutAsync("WallForgeCookie");
            return Results.Unauthorized();
        }
        // Account lookup is asynchronous. Re-check the lease and dynamic role
        // after it resolves, before handing control to an authorized endpoint.
        if (registry.Read(context.User, ticket.Properties) is null) return Results.Unauthorized();
        role = accounts.GetRole(name);
        if (role is null)
        {
            registry.RevokeUser(name!);
            await context.SignOutAsync("WallForgeCookie");
            return Results.Unauthorized();
        }
        context.Items["wallforge-role"] = role;
        return await next(invocation);
    }
}
