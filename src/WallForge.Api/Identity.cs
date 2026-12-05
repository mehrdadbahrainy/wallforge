using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Antiforgery;

namespace WallForge.Api;

public static class LinuxUserNames
{
    private static readonly Regex Pattern = new(@"^[a-z_][a-z0-9_-]{0,31}\$?\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    public static bool IsValid(string? name) => name is not null && name.Length <= 32 && name != "root" && Pattern.IsMatch(name);
}

public static class CsrfGuard
{
    public static async Task<bool> ValidAsync(HttpContext context, IAntiforgery antiforgery)
    {
        // Unsafe authentication requests must never be evaluated over plain HTTP.
        // TLS termination is permitted only through a previously configured trusted proxy.
        if (!context.Request.IsHttps) return false;
        // Strict same-site cookies and explicit anti-forgery token are both mandatory.
        if (context.Request.Headers.Origin.Count > 0 &&
            !string.Equals(context.Request.Headers.Origin.ToString(),
                $"{context.Request.Scheme}://{context.Request.Host}", StringComparison.OrdinalIgnoreCase))
            return false;
        try { return await antiforgery.IsRequestValidAsync(context); }
        catch (AntiforgeryValidationException) { return false; }
    }
}

/// <summary>
/// An unprivileged .NET client for one fixed, argument-exact privileged PAM helper.
/// Secrets travel over the child's standard input, never command-line arguments.
/// </summary>
public sealed class PamAuthenticator
{
    private const int MaximumPasswordBytes = 1024;

    internal static void CleanupProcess(Action kill)
    {
        try { kill(); }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
        catch (AggregateException ex) when (ex.Flatten().InnerExceptions.All(e =>
            e is System.ComponentModel.Win32Exception or InvalidOperationException))
        {
            // sudo may own privileged descendants which the API cannot signal.
            // The fixed PAM helper enforces its own ten-second alarm.
        }
    }

    public Task<bool> AuthenticateAsync(string username, string password, CancellationToken cancellationToken) =>
        AuthenticateCoreAsync(username, password, cancellationToken, process => process.Start());

    internal static async Task<bool> AuthenticateCoreAsync(string username, string password, CancellationToken cancellationToken, Func<Process, bool> start)
    {
        if (!OperatingSystem.IsLinux() || !LinuxUserNames.IsValid(username) ||
            string.IsNullOrEmpty(password) || password.Contains('\0')) return false;

        var nameBytes = Encoding.UTF8.GetBytes(username);
        var passwordBytes = Encoding.UTF8.GetBytes(password);

        byte[]? payload = null;
        try
        {
            if (nameBytes.Length > 32 || passwordBytes.Length > MaximumPasswordBytes) return false;
            payload = new byte[4 + nameBytes.Length + passwordBytes.Length];
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(0, 2), (ushort)nameBytes.Length);
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(2, 2), (ushort)passwordBytes.Length);
            nameBytes.CopyTo(payload.AsSpan(4));
            passwordBytes.CopyTo(payload.AsSpan(4 + nameBytes.Length));

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo("/usr/bin/sudo")
                {
                    UseShellExecute = false,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = false,
                    CreateNoWindow = true
                }
            };
            process.StartInfo.ArgumentList.Add("-n");
            process.StartInfo.ArgumentList.Add("/usr/local/libexec/wallforge-pam-auth");
            process.StartInfo.Environment["LC_ALL"] = "C";
            if (!start(process)) return false;
            try
            {
                await process.StandardInput.BaseStream.WriteAsync(payload, timeout.Token);
                await process.StandardInput.BaseStream.FlushAsync(timeout.Token);
                process.StandardInput.Close();
                var answer = new byte[1];
                var count = await process.StandardOutput.BaseStream.ReadAsync(answer, timeout.Token);
                await process.WaitForExitAsync(timeout.Token);
                return !timeout.IsCancellationRequested && count == 1 && answer[0] == (byte)'1' && process.ExitCode == 0;
            }
            finally
            {
                if (!process.HasExited)
                {
                    CleanupProcess(() => process.Kill(entireProcessTree: true));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
        {
            return false; // Fail closed when privilege broker is unavailable.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }
}
