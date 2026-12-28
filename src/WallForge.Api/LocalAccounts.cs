using System.Globalization;

namespace WallForge.Api;

public sealed record LinuxUser(string UserName, int Uid, int Gid, string Home, string Shell, bool SystemAccount);
public sealed record LinuxGroup(string Name, int Gid, string[] Members);
public sealed record UsersSnapshot(LinuxUser[] Users, LinuxGroup[] Groups);

/// <summary>Ubuntu local /etc/passwd and /etc/group only. Never reads shadow or passwords.</summary>
public sealed class LocalAccountStore
{
    private readonly string _passwd;
    private readonly string _group;
    public LocalAccountStore() : this("/etc/passwd", "/etc/group") { }
    public LocalAccountStore(string passwdPath, string groupPath)
    { _passwd = passwdPath; _group = groupPath; }

    public UsersSnapshot GetInventory()
    {
        var users = File.ReadLines(_passwd).Select(ParseUser).Where(u => u is not null).Cast<LinuxUser>().ToArray();
        var groups = File.ReadLines(_group).Select(ParseGroup).Where(g => g is not null).Cast<LinuxGroup>().ToArray();
        return new(users, groups);
    }

    public string? GetRole(string? userName)
    {
        if (!LinuxUserNames.IsValid(userName)) return null;
        try
        {
            // Authorization needs only the matching UID/GID and two named groups.
            // Read fresh files on every check, including the post-PAM recheck;
            // do not allocate inventory objects or cache any authorization state.
            Span<Range> userFields = stackalloc Range[8];
            int? uid = null;
            int gid = 0;
            foreach (var line in File.ReadLines(_passwd))
            {
                var value = line.AsSpan();
                // Preserve the first valid matching record and exact full-field
                // validation. Read through EOF so I/O errors remain fail-closed.
                if (uid is not null || value.Split(userFields, ':') != 7 ||
                    !value[userFields[0]].SequenceEqual(userName.AsSpan()) ||
                    !int.TryParse(value[userFields[2]], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedUid) ||
                    !int.TryParse(value[userFields[3]], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedGid)) continue;
                uid = parsedUid;
                gid = parsedGid;
            }
            if (uid is null or < 1000 or 65534) return null;
            Span<Range> groupFields = stackalloc Range[5];
            bool admin = false, viewer = false;
            foreach (var line in File.ReadLines(_group))
            {
                var value = line.AsSpan();
                if (value.Split(groupFields, ':') != 4) continue;
                var name = value[groupFields[0]];
                var isAdmin = name.SequenceEqual("wallforge-admin");
                if (!isAdmin && !name.SequenceEqual("wallforge-viewer")) continue;
                if (!int.TryParse(value[groupFields[2]], NumberStyles.None, CultureInfo.InvariantCulture, out var groupGid)) continue;
                if (groupGid != gid && !ContainsMember(value[groupFields[3]], userName.AsSpan())) continue;
                if (isAdmin) admin = true;
                else viewer = true;
            }
            return admin ? "admin" : viewer ? "viewer" : null;
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static bool ContainsMember(ReadOnlySpan<char> members, ReadOnlySpan<char> userName)
    {
        foreach (var range in members.Split(','))
            if (members[range].SequenceEqual(userName)) return true;
        return false;
    }

    public static LinuxUser? ParseUser(string line)
    {
        var p = line.Split(':');
        if (p.Length != 7 ||
            !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out var uid) ||
            !int.TryParse(p[3], NumberStyles.None, CultureInfo.InvariantCulture, out var gid))
            return null;
        return new LinuxUser(p[0], uid, gid, p[5], p[6], uid < 1000 || uid == 65534);
    }

    public static LinuxGroup? ParseGroup(string line)
    {
        var p = line.Split(':');
        if (p.Length != 4 || !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out var gid))
            return null;
        return new LinuxGroup(p[0], gid, p[3].Length == 0 ? [] : p[3].Split(',', StringSplitOptions.RemoveEmptyEntries));
    }
}
