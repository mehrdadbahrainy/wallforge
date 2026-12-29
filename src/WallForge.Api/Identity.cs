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
internal enum AccountStatus { Active, Inactive, Unavailable }
internal interface IAccountStatusVerifier
{
    Task<AccountStatus> CheckAsync(string username, CancellationToken cancellationToken);
}

public sealed class PamAuthenticator : IAccountStatusVerifier
{
    private const int MaximumPasswordBytes = 1024;
    private readonly SemaphoreSlim statusSlots = new(16, 16);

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
        // Zero-length password is reserved for the account-status protocol, never login.
        if (string.IsNullOrEmpty(password) || password.Contains('\0')) return false;
        return await CallHelperAsync(username, password, cancellationToken, start) == AccountStatus.Active;
    }

    async Task<AccountStatus> IAccountStatusVerifier.CheckAsync(string username, CancellationToken cancellationToken)
    {
        // Bound child-process concurrency; unavailable is fail-closed but not
        // evidence of an actually locked Linux account.
        try
        {
            if (!await statusSlots.WaitAsync(TimeSpan.FromSeconds(1), cancellationToken)) return AccountStatus.Unavailable;
            try { return await CallHelperAsync(username, "", cancellationToken, process => process.Start()); }
            finally { statusSlots.Release(); }
        }
        catch (OperationCanceledException) { return AccountStatus.Unavailable; }
    }

    private static async Task<AccountStatus> CallHelperAsync(string username, string password, CancellationToken cancellationToken, Func<Process, bool> start)
    {
        if (!OperatingSystem.IsLinux() || !LinuxUserNames.IsValid(username)) return AccountStatus.Unavailable;

        var nameBytes = Encoding.UTF8.GetBytes(username);
        var passwordBytes = Encoding.UTF8.GetBytes(password);

        byte[]? payload = null;
        try
        {
            if (nameBytes.Length > 32 || passwordBytes.Length > MaximumPasswordBytes) return AccountStatus.Unavailable;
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
            if (!start(process)) return AccountStatus.Unavailable;
            try
            {
                // Accessing a redirected stream transfers its lifetime to the caller;
                // Process.Dispose alone does not close an accessed synchronous reader.
                // Explicit disposal keeps descriptors bounded without waiting for GC.
                using var input = process.StandardInput;
                using var output = process.StandardOutput;
                await input.BaseStream.WriteAsync(payload, timeout.Token);
                await input.BaseStream.FlushAsync(timeout.Token);
                input.Close(); // exact EOF is part of the helper protocol
                var answer = new byte[2];
                var count = 0;
                while (count < answer.Length)
                {
                    var n = await output.BaseStream.ReadAsync(answer.AsMemory(count), timeout.Token);
                    if (n == 0) break;
                    count += n;
                }
                await process.WaitForExitAsync(timeout.Token);
                if (timeout.IsCancellationRequested || count != 1 || process.ExitCode != 0) return AccountStatus.Unavailable;
                return answer[0] == (byte)'1' ? AccountStatus.Active : answer[0] == (byte)'0' ? AccountStatus.Inactive : AccountStatus.Unavailable;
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
            return AccountStatus.Unavailable; // Fail closed when privilege broker is unavailable.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }
}
