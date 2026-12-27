using Microsoft.AspNetCore.Authentication;

namespace WallForge.Api;

internal static class SessionMetadata
{
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(20);

    // Only the already authenticated ticket contributes timing data. No claim, token,
    // cookie or key is returned, and neither this read nor background polling renews it.
    internal static UserSession? FromTicket(string name, string role, string mode, AuthenticationProperties? properties, DateTimeOffset now)
    {
        if (properties?.IssuedUtc is not { } issued || properties.ExpiresUtc is not { } expires ||
            issued > now || expires <= now || expires - issued > Lifetime)
            return null;
        return new UserSession(name, role, mode, issued, expires, now);
    }
}
