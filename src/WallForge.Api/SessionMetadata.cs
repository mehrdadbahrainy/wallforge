using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;

namespace WallForge.Api;

// In-memory, server-authoritative leases. Full process restart deliberately invalidates
// every cookie, even when Data Protection keys persist. Never serialize the handle in
// API responses/logs. The separate random instance label is only a UI continuity hint.
internal sealed class SessionRegistry(TimeProvider clock)
{
    internal const string HandleClaim = ClaimTypes.NameIdentifier;
    internal static readonly TimeSpan IdleLifetime = TimeSpan.FromMinutes(20);
    internal static readonly TimeSpan AbsoluteLifetime = TimeSpan.FromHours(8);
    private readonly object gate = new();
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private const int Capacity = 4096;
    private const int PerUserCapacity = 32;

    internal sealed record Entry(string Handle, string Instance, string Name, DateTimeOffset Issued,
        DateTimeOffset Absolute, DateTimeOffset Idle, long Start, long Renewed, DateTimeOffset LastObserved)
    {
        internal ClaimsPrincipal Principal() => new(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, Name), new Claim(HandleClaim, Handle)], "WallForgeCookie"));
        internal AuthenticationProperties Ticket() => new()
        { IssuedUtc = Issued, ExpiresUtc = Absolute, AllowRefresh = false };
        internal UserSession Public(string role, string mode, DateTimeOffset now) =>
            new(Name, role, mode, Issued, Idle, Absolute, now, Instance);
    }

    // Lease state and observation time are one atomic registry observation.
    // A concurrent renewal cannot pair an older idle deadline with a newer time.
    internal readonly record struct Observation(Entry Lease, DateTimeOffset ServerTime)
    {
        internal UserSession Public(string role, string mode) => Lease.Public(role, mode, ServerTime);
    }

    private bool Alive(Entry entry, DateTimeOffset now, long stamp) =>
        now >= entry.LastObserved && now < entry.Idle && now < entry.Absolute &&
        clock.GetElapsedTime(entry.Start, stamp) < AbsoluteLifetime &&
        clock.GetElapsedTime(entry.Renewed, stamp) < IdleLifetime;

    private (DateTimeOffset Now, long Stamp) Current() => (clock.GetUtcNow(), clock.GetTimestamp());

    internal Entry? Create(string name) => CreateSnapshot(name)?.Lease;
    internal Observation? CreateSnapshot(string name)
    {
        if (!LinuxUserNames.IsValid(name)) return null;
        lock (gate)
        {
            var (now, stamp) = Current();
            foreach (var key in entries.Where(item => !Alive(item.Value, now, stamp)).Select(item => item.Key).ToArray())
                entries.Remove(key);
            // Exhaustion does not evict an active operator's session.
            if (entries.Count >= Capacity || entries.Values.Count(e => e.Name == name) >= PerUserCapacity) return null;
            var issued = DateTimeOffset.FromUnixTimeSeconds(now.ToUnixTimeSeconds());
            var absolute = issued + AbsoluteLifetime;
            var entry = new Entry(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), name, issued, absolute,
                issued + IdleLifetime, stamp, stamp, now);
            return entries.TryAdd(entry.Handle, entry) ? new Observation(entry, now) : null;
        }
    }

    private Entry? ReadLocked(ClaimsPrincipal? principal, AuthenticationProperties? ticket, DateTimeOffset now, long stamp)
    {
        var handle = principal?.FindFirstValue(HandleClaim);
        if (handle is null || !entries.TryGetValue(handle, out var entry)) return null;
        // A forged, stale or mismatched ticket may not revoke another lease nor
        // change its identity. Only its original protected cookie authorizes it.
        if (principal?.Identity?.Name != entry.Name || ticket?.IssuedUtc != entry.Issued ||
            ticket?.ExpiresUtc != entry.Absolute) return null;
        if (!Alive(entry, now, stamp)) { entries.Remove(handle); return null; }
        return entry;
    }
    internal Entry? Read(ClaimsPrincipal? principal, AuthenticationProperties? ticket) =>
        ReadSnapshot(principal, ticket)?.Lease;
    internal Observation? ReadSnapshot(ClaimsPrincipal? principal, AuthenticationProperties? ticket)
    {
        lock (gate)
        {
            var (now, stamp) = Current();
            return ReadLocked(principal, ticket, now, stamp) is { } entry ? new Observation(entry, now) : null;
        }
    }

    internal Entry? Renew(ClaimsPrincipal? principal, AuthenticationProperties? ticket) =>
        RenewSnapshot(principal, ticket)?.Lease;
    internal Observation? RenewSnapshot(ClaimsPrincipal? principal, AuthenticationProperties? ticket, string? expectedInstance = null)
    {
        // Check and extend under one lock; a logout or expiry cannot be undone by
        // a racing renewal, nor can a delayed renewal shrink a later deadline.
        lock (gate)
        {
            var (now, stamp) = Current();
            var entry = ReadLocked(principal, ticket, now, stamp);
            if (entry is null || (expectedInstance is not null && entry.Instance != expectedInstance)) return null;
            if (clock.GetElapsedTime(entry.Renewed, stamp) < TimeSpan.FromSeconds(15)) return new Observation(entry, now);
            var idle = now + IdleLifetime;
            if (idle > entry.Absolute) idle = entry.Absolute;
            if (idle < entry.Idle) idle = entry.Idle;
            var next = entry with { Idle = idle, Renewed = stamp, LastObserved = now };
            entries[entry.Handle] = next;
            return new Observation(next, now);
        }
    }

    internal void Revoke(ClaimsPrincipal? principal, AuthenticationProperties? ticket)
    {
        lock (gate)
        {
            var (now, stamp) = Current();
            if (ReadLocked(principal, ticket, now, stamp) is { } entry) entries.Remove(entry.Handle);
        }
    }

    internal void RevokeUser(string name)
    {
        lock (gate)
            foreach (var key in entries.Where(p => p.Value.Name == name).Select(p => p.Key).ToArray()) entries.Remove(key);
    }
}
