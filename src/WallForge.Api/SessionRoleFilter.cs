using Microsoft.AspNetCore.Authentication;

namespace WallForge.Api;

internal static class SessionRoleFilter
{
    internal static async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var context = invocation.HttpContext;
        var accounts = context.RequestServices.GetRequiredService<LocalAccountStore>();
        var name = context.User.Identity?.Name;
        var role = accounts.GetRole(name);
        if (role is null)
        {
            await context.SignOutAsync("WallForgeCookie");
            return Results.Unauthorized();
        }
        context.Items["wallforge-role"] = role;
        return await next(invocation);
    }
}
