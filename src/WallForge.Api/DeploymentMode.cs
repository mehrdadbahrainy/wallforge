namespace WallForge.Api;

/// <summary>Container write access is opt-in and requires the host launcher attestation.</summary>
public sealed class DeploymentMode
{
    internal DeploymentMode(bool container, bool requested, bool writable = false, bool attested = false)
    {
        Name = container && writable && attested && !requested ? "docker-writable-lab"
            : container && requested && !writable ? "docker-lab"
            : container || requested || writable ? "restricted" : "native";
    }
    public string Name { get; }
    public bool LabReadOnly => Name == "docker-lab";
    public bool Native => Name == "native";
    public bool CanMutate => Native || Name == "docker-writable-lab";
    public static DeploymentMode Detect(string? setting, string? writable = null)
    {
        bool container = OperatingSystem.IsLinux() && File.Exists("/.dockerenv");
        bool attested = container && writable == "1" && HasLabAttestation("/etc/wallforge/docker-writable-lab");
        // Root agent independently validates ownership, path and marker before opening its socket.
        return new(container, setting == "1", writable == "1", attested);
    }

    internal static bool HasLabAttestation(string marker)
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            return File.GetUnixFileMode(marker) == (UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead)
                && File.ReadAllText(marker) == $"wallforge-docker-writable-v1 {Environment.MachineName}\n";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}
