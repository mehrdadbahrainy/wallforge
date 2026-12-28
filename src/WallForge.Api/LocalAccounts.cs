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
    private readonly Func<string, FileStream> _openRoleFile;
    public LocalAccountStore() : this("/etc/passwd", "/etc/group") { }
    public LocalAccountStore(string passwdPath, string groupPath) : this(passwdPath, groupPath, OpenRoleFile) { }
    // Internal-only fault injection for the fresh reader ownership regression.
    // Production always uses the same fixed read-only file opening flags.
    internal LocalAccountStore(string passwdPath, string groupPath, Func<string, FileStream> openRoleFile)
    { _passwd = passwdPath; _group = groupPath; _openRoleFile = openRoleFile; }
    private static FileStream OpenRoleFile(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1, FileOptions.SequentialScan);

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
            Span<char> scratch = stackalloc char[4096];
            Span<Range> userFields = stackalloc Range[8];
            int? uid = null;
            int gid = 0;
            using (var users = new FreshLines(_openRoleFile(_passwd), scratch))
            while (users.TryRead(out var value))
            {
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
            using (var groups = new FreshLines(_openRoleFile(_group), scratch))
            while (groups.TryRead(out var value))
            {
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

    // Small local account files are scanned directly in a bounded caller-owned
    // scratch span. StreamReader remains the canonical decoder (BOM/UTF8,
    // CR/LF/CRLF); disabling redundant FileStream buffering and avoiding line
    // strings removes allocation on the frequent authorization path. Larger
    // files use ordinary streamed ReadLine on the same freshly opened inode,
    // not an unbounded allocation or a cache. No role data survives the call.
    private ref struct FreshLines
    {
        private readonly FileStream stream;
        private StreamReader reader;
        private ReadOnlySpan<char> remaining;
        private readonly bool buffered;

        internal FreshLines(FileStream opened, Span<char> scratch)
        {
            stream = opened;
            reader = null!;
            remaining = default;
            buffered = false;
            try
            {
                reader = OpenReader(stream);
                var length = reader.ReadBlock(scratch);
                if (length < scratch.Length || reader.Peek() == -1)
                {
                    remaining = scratch[..length];
                    buffered = true;
                }
                else
                {
                    // Rewind the same descriptor and reset BOM/decoder state.
                    // ReadLine retains the previous streaming behavior for
                    // arbitrary file and line lengths, including past 4KiB.
                    reader.Dispose();
                    stream.Seek(0, SeekOrigin.Begin);
                    reader = OpenReader(stream);
                }
            }
            catch
            {
                try { reader?.Dispose(); }
                finally { stream.Dispose(); }
                throw;
            }
        }

        private static StreamReader OpenReader(FileStream source) =>
            new(source, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 512, leaveOpen: true);

        internal bool TryRead(out ReadOnlySpan<char> line)
        {
            if (!buffered)
            {
                var text = reader.ReadLine();
                line = text.AsSpan();
                return text is not null;
            }
            if (remaining.IsEmpty) { line = default; return false; }
            var end = remaining.IndexOfAny('\r', '\n');
            if (end < 0) { line = remaining; remaining = default; return true; }
            line = remaining[..end];
            var skip = remaining[end] == '\r' && end + 1 < remaining.Length && remaining[end + 1] == '\n' ? 2 : 1;
            remaining = remaining[(end + skip)..];
            return true;
        }

        public void Dispose()
        {
            try { reader.Dispose(); }
            finally { stream.Dispose(); }
        }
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
