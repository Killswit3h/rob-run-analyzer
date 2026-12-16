using System.ComponentModel;
using System.Runtime.InteropServices;
using RobRunAnalyzer.Core.Analysis;

namespace RobRunAnalyzer.Windows;

/// <summary>Reads another process's memory through documented APIs. The handle it opens cannot write.</summary>
public sealed class WindowsProcessMemoryReader : IProcessMemoryReader, IDisposable
{
    private readonly IntPtr _handle;

    /// <exception cref="Win32Exception">Windows refused to open the process.</exception>
    public WindowsProcessMemoryReader(int pid)
    {
        // VirtualQueryEx needs PROCESS_QUERY_INFORMATION; ReadProcessMemory needs PROCESS_VM_READ.
        _handle = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, pid);
        if (_handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public int Query(ulong address, out MemoryRegion region)
    {
        region = default;
        nuint written = Native.VirtualQueryEx(_handle, (nuint)address, out Native.MEMORY_BASIC_INFORMATION mbi, (nuint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>());
        if (written == 0) return LastError();
        region = new MemoryRegion((ulong)mbi.BaseAddress, (ulong)mbi.RegionSize, mbi.State, mbi.Protect);
        return 0;
    }

    public int Read(ulong address, byte[] buffer, int count)
    {
        if (!Native.ReadProcessMemory(_handle, (nuint)address, buffer, (nuint)count, out nuint read)) return LastError();
        return read == (nuint)count ? 0 : ErrorPartialCopy;
    }

    private const int ErrorPartialCopy = 299;
    private const int ErrorGenFailure = 31;

    /// <summary>A failed call must never look like success, even if Windows left no error code.</summary>
    private static int LastError() => Marshal.GetLastWin32Error() is var error and not 0 ? error : ErrorGenFailure;

    public void Dispose() => Native.CloseHandle(_handle);
}
