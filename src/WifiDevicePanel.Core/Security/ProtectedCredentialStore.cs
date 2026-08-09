using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using WifiDevicePanel.Core.Models;
using WifiDevicePanel.Core.Persistence;

namespace WifiDevicePanel.Core.Security;

public interface ICredentialStore
{
    Task SaveAsync(string profileId, RouterCredentials credentials, CancellationToken cancellationToken = default);
    Task<RouterCredentials?> LoadAsync(string profileId, CancellationToken cancellationToken = default);
    Task DeleteAsync(string profileId, CancellationToken cancellationToken = default);
}

public sealed class ProtectedCredentialStore : ICredentialStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WifiDevicePanel/v1/router-credentials");
    private readonly AppPaths _paths;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> Locks =
        new(StringComparer.OrdinalIgnoreCase);

    public ProtectedCredentialStore(AppPaths paths)
    {
        _paths = paths;
    }

    public async Task SaveAsync(string profileId, RouterCredentials credentials, CancellationToken cancellationToken = default)
    {
        EnsureWindows();
        Directory.CreateDirectory(_paths.CredentialsDirectory);
        var plain = JsonSerializer.SerializeToUtf8Bytes(credentials);
        try
        {
            var encrypted = Protect(plain);
            var path = PathFor(profileId);
            var gate = Locks.GetOrAdd(path, _ => new SemaphoreSlim(1, 1));
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                await using (var stream = new FileStream(
                                 temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
                                 FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    await stream.WriteAsync(encrypted, cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    stream.Flush(true);
                }

                AtomicJsonFile.ReplaceWithBackup(temporary, path);
            }
            finally
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }

                gate.Release();
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
        }
    }

    public async Task<RouterCredentials?> LoadAsync(string profileId, CancellationToken cancellationToken = default)
    {
        EnsureWindows();
        var path = PathFor(profileId);
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            var encrypted = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
            var plain = Unprotect(encrypted);
            try
            {
                return JsonSerializer.Deserialize<RouterCredentials>(plain);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or
                                          System.ComponentModel.Win32Exception or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    public async Task DeleteAsync(string profileId, CancellationToken cancellationToken = default)
    {
        var path = PathFor(profileId);
        var gate = Locks.GetOrAdd(path, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }

            var backup = path + ".bak";
            if (File.Exists(backup))
            {
                File.Delete(backup);
            }
        }
        finally
        {
            gate.Release();
        }
    }

    private string PathFor(string profileId)
    {
        var safeId = new string(profileId.Where(char.IsLetterOrDigit).ToArray());
        if (safeId.Length == 0)
        {
            throw new ArgumentException("无效的凭据配置标识。", nameof(profileId));
        }

        return Path.Combine(_paths.CredentialsDirectory, safeId + ".bin");
    }

    private static byte[] Protect(byte[] input) => Transform(input, true);
    private static byte[] Unprotect(byte[] input) => Transform(input, false);

    private static byte[] Transform(byte[] input, bool protect)
    {
        using var inputBlob = DataBlob.FromBytes(input);
        using var entropyBlob = DataBlob.FromBytes(Entropy);
        var inputNative = inputBlob.Value;
        var entropyNative = entropyBlob.Value;
        DataBlob outputBlob;
        var success = protect
            ? CryptProtectData(ref inputNative, null, ref entropyNative, IntPtr.Zero, IntPtr.Zero, 1, out outputBlob)
            : CryptUnprotectData(ref inputNative, IntPtr.Zero, ref entropyNative, IntPtr.Zero, IntPtr.Zero, 1, out outputBlob);
        if (!success)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            var result = new byte[outputBlob.Length];
            Marshal.Copy(outputBlob.Data, result, 0, outputBlob.Length);
            return result;
        }
        finally
        {
            LocalFree(outputBlob.Data);
        }
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("路由器凭据保护仅支持 Windows。");
        }
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref NativeBlob dataIn, string? description, ref NativeBlob optionalEntropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref NativeBlob dataIn, IntPtr description, ref NativeBlob optionalEntropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeBlob
    {
        public int Length;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob : IDisposable
    {
        public int Length;
        public IntPtr Data;

        public NativeBlob Value => new() { Length = Length, Data = Data };

        public static DataBlob FromBytes(byte[] bytes)
        {
            var blob = new DataBlob { Length = bytes.Length, Data = Marshal.AllocHGlobal(bytes.Length) };
            Marshal.Copy(bytes, 0, blob.Data, bytes.Length);
            return blob;
        }

        public void Dispose()
        {
            if (Data != IntPtr.Zero)
            {
                for (var index = 0; index < Length; index++)
                {
                    Marshal.WriteByte(Data, index, 0);
                }

                Marshal.FreeHGlobal(Data);
                Data = IntPtr.Zero;
                Length = 0;
            }
        }
    }
}
