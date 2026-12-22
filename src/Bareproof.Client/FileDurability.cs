using System.Runtime.InteropServices;

namespace Bareproof.Client;

/// <summary>Makes a file rename survive power loss. .NET can flush a file but not the folder that names it.</summary>
internal static class FileDurability
{
    private const int NotSupportedByFileSystem = 22; // EINVAL

    /// <summary>Flushes a folder to disk on Unix-like systems. Windows has no equivalent call, so there this does nothing.</summary>
    public static void FlushFolder(string folder)
    {
        if (OperatingSystem.IsWindows()) return;
        var handle = Open(folder, 0);
        if (handle < 0) throw new IOException($"Could not open the vault folder to flush it (error {Marshal.GetLastPInvokeError()}).");
        try
        {
            if (FSync(handle) != 0 && Marshal.GetLastPInvokeError() is var error and not NotSupportedByFileSystem)
                throw new IOException($"Could not flush the vault folder (error {error}).");
        }
        finally { _ = Close(handle); }
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FSync(int handle);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int handle);
}
