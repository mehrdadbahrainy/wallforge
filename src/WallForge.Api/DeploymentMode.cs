namespace WallForge.Api;

/// <summary>Docker previews never contact the native privileged mutation agent.</summary>
public sealed class DeploymentMode
{
    internal DeploymentMode(bool container, bool requested)
    {
        Name = container && requested ? "docker-lab" : (container || requested ? "restricted" : "native");
    }
    public string Name { get; }
    public bool LabReadOnly => Name == "docker-lab";
    public bool Native => Name == "native";
    public static DeploymentMode Detect(string? setting) =>
        new(OperatingSystem.IsLinux() && File.Exists("/.dockerenv"), setting == "1");
}
