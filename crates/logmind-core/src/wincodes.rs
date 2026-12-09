//! Windows diagnostic knowledge base.
//!
//! Recognises documented Windows error identifiers in logs, event-log exports, installer logs,
//! crash reports and pasted error messages: NTSTATUS exception codes, HRESULT / Win32 codes, stop
//! (bug check) codes, Event Viewer events, Windows Installer (MSI) errors, IIS / ASP.NET Core
//! errors, SQL Server errors, and frequent Windows-specific runtime messages (PowerShell, Python,
//! .NET, Git, cmd).
//!
//! Identifying a documented code is exact (the code means what Microsoft documents it to mean);
//! the *cause* behind it is still a hypothesis, so findings built from these entries are reported
//! with `Confidence::High`, never `Verified`, and carry the ordered remediation an experienced
//! Windows engineer would follow.
//!
//! `sig` links an entry to a failure signature in [`crate::knowledge`] so the root-cause engine
//! can place it in a causal chain (e.g. a disk bad-block event is a root cause of later crashes).

use crate::model::Severity;
use once_cell::sync::Lazy;
use regex::Regex;

pub struct WinEntry {
    pub id: &'static str,
    pub family: &'static str,
    /// Canonical code as documented (e.g. `0xC0000005`, `1603`, `Event 41`), empty for messages.
    pub code: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    /// Failure signature this maps to for root-cause correlation ("" = none).
    pub sig: &'static str,
    pub meaning: &'static str,
    pub causes: &'static str,
    pub steps: &'static [&'static str],
    pub re: Regex,
    /// Lower = more specific; used to pick the best entry when several match.
    pub priority: u8,
}

impl WinEntry {
    pub fn headline(&self) -> String {
        // "Windows Event Event 41 …" reads badly: the code already names the family.
        let fam_in_code = self
            .code
            .split_whitespace()
            .next()
            .is_some_and(|w| self.family.contains(w));
        match (self.code.is_empty(), self.name.is_empty()) {
            (false, false) if fam_in_code => format!("{} ({})", self.code, self.name),
            (false, false) => format!("{} {} ({})", self.family, self.code, self.name),
            (false, true) => format!("{} {}", self.family, self.code),
            (true, false) => format!("{}: {}", self.family, self.name),
            _ => self.family.to_string(),
        }
    }
}

/// Pattern for a 32-bit hex code: 0xC0000005, C0000005 after "code", and the unsigned/signed
/// decimal forms that appear as process exit codes (3221225477 / -1073741819).
fn hex_pat(hex: &str) -> String {
    let v = u32::from_str_radix(hex, 16).unwrap();
    let signed = v as i32;
    let mut alts = vec![
        format!(r"0x0*{}\b", hex),
        format!(
            r"(?:exception|error|exit|status|return|result|stop)[ _]?(?:code|value)?[\s:=(]{{0,4}}{}\b",
            hex
        ),
    ];
    if v >= 0x8000_0000 {
        alts.push(format!(r"(?:^|[^\w.-]){}\b", v));
        alts.push(format!(r"(?:^|[^\w.]){}\b", signed));
    }
    format!("(?i)(?:{})", alts.join("|"))
}

/// Bug check codes appear as 0x0000000A, 0xA or by name; require a stop/bugcheck context for the
/// short numeric forms so register dumps do not match.
fn bugcheck_pat(code: u32, name: &str) -> String {
    format!(
        r"(?i)(?:\b{}\b|(?:bug ?check|stop code|stop error|bugcheck ?code|BlueScreen|BCCode)\D{{0,24}}(?:0x)?0*{:x}\b)",
        name, code
    )
}

macro_rules! e {
    ($id:expr, $fam:expr, $code:expr, $name:expr, $sev:expr, $sig:expr, $re:expr, $pri:expr, $meaning:expr, $causes:expr, [$($s:expr),* $(,)?]) => {
        WinEntry { id: $id, family: $fam, code: $code, name: $name, severity: $sev, sig: $sig, meaning: $meaning, causes: $causes, steps: &[$($s),*], re: Regex::new(&$re).unwrap(), priority: $pri }
    };
}

const DUMP_STEPS: &str = "Enable local crash dumps (registry key HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps, DumpType=2), reproduce the crash, then open the .dmp in WinDbg and run !analyze -v to see the faulting call stack.";

pub static ENTRIES: Lazy<Vec<WinEntry>> = Lazy::new(|| {
    use Severity::*;
    let s = |x: &str| x.to_string();
    vec![
        // ───────────── NTSTATUS / exception codes (process crashes) ─────────────
        e!("ntstatus.access_violation", "Exception", "0xC0000005", "STATUS_ACCESS_VIOLATION", Critical, "null.reference", hex_pat("C0000005"), 1,
            "The process read or wrote memory it does not own and Windows terminated it. In managed code this surfaces as an AccessViolationException; in native code it is the most common crash type.",
            "A bug in native code (null pointer, use-after-free, buffer overrun) in the application or in a loaded third-party module: plug-in, shell extension, antivirus/overlay hook, outdated graphics driver. Random faulting modules on every crash point to faulty RAM or overclocking.",
            ["Read 'Faulting module name' in the Application event log (event 1000): the module, not the application, is usually the culprit.", "If the module is a third-party DLL (antivirus, screen recorder, overlay, printer/shell extension), update or disable it and retry.", "If it is the application's own module, update the application and its runtime (Visual C++ Redistributable, .NET).", DUMP_STEPS, "If the faulting module differs from crash to crash, run Windows Memory Diagnostic (mdsched.exe) and remove any overclock."]),
        e!("ntstatus.stack_buffer_overrun", "Exception", "0xC0000409", "STATUS_STACK_BUFFER_OVERRUN / fail-fast", Critical, "process.crash", hex_pat("C0000409"), 1,
            "The process terminated itself through a security fail-fast. Despite the name this is raised for any __fastfail(), including detected stack-cookie corruption, invalid parameter handlers and some runtime checks.",
            "Memory corruption detected by the C runtime, an invalid parameter passed to a CRT function, or an intentional fail-fast in a framework (e.g. an unhandled exception in a WinRT/UWP callback).",
            ["Check the faulting module in event 1000; ucrtbase.dll or a framework DLL means the application passed it bad data.", "Install the latest Visual C++ Redistributable (x86 and x64) and update the application.", DUMP_STEPS]),
        e!("ntstatus.heap_corruption", "Exception", "0xC0000374", "STATUS_HEAP_CORRUPTION", Critical, "process.crash", hex_pat("C0000374"), 1,
            "Windows detected that the process heap is corrupted and stopped the process. The code that crashed is often not the code that corrupted memory.",
            "Double free, buffer overflow or use-after-free in native code, frequently in a third-party module.",
            ["Note the faulting module (ntdll.dll is the reporter, not the cause).", "Enable full page heap for the executable (gflags /p /enable app.exe /full from the Windows SDK) and reproduce: the crash then happens at the corrupting instruction.", DUMP_STEPS]),
        e!("ntstatus.stack_overflow", "Exception", "0xC00000FD", "STATUS_STACK_OVERFLOW", Critical, "process.crash", hex_pat("C00000FD"), 1,
            "The thread used up its stack (1 MB by default) and the process was terminated. A .NET process cannot catch this.",
            "Unbounded recursion (a property calling itself, recursive event handlers, deeply nested data processed recursively) or very large stack allocations.",
            ["Look for recursion in the stack trace or dump: the same frames repeat thousands of times.", "Fix the termination condition or convert the recursion to a loop.", DUMP_STEPS]),
        e!("ntstatus.dll_not_found", "Exception", "0xC0000135", "STATUS_DLL_NOT_FOUND", High, "dep.missing", hex_pat("C0000135"), 1,
            "The program could not start because a DLL it depends on was not found.",
            "A missing runtime (Visual C++ Redistributable, .NET Framework/.NET runtime, DirectX), an incomplete installation, or a DLL removed by antivirus.",
            ["Run the program from a command prompt: Windows usually names the missing DLL in a message box.", "Install both x86 and x64 Visual C++ Redistributables (2015-2022) and the .NET runtime version the program targets.", "Repair or reinstall the application.", "Use Dependencies (github.com/lucasg/Dependencies) on the .exe to list unresolved DLLs."]),
        e!("ntstatus.entrypoint_not_found", "Exception", "0xC0000139", "STATUS_ENTRYPOINT_NOT_FOUND", High, "dep.missing", hex_pat("C0000139"), 1,
            "A DLL was found, but it does not export a function the program needs: the DLL is a different version than the one the program was built against.",
            "An older copy of the DLL earlier in the search path (application folder, PATH), or a partially updated installation.",
            ["Search for duplicate copies of the DLL named in the error (where /r C:\\ name.dll).", "Remove stale copies from the application folder and PATH, then repair the application."]),
        e!("ntstatus.invalid_image_format", "Exception", "0xC000007B", "STATUS_INVALID_IMAGE_FORMAT", High, "dep.missing", hex_pat("C000007B"), 1,
            "The application was unable to start correctly: a DLL is for the wrong architecture (32-bit vs 64-bit) or is corrupted.",
            "A 32-bit DLL loaded by a 64-bit process (or the reverse), typically a Visual C++ runtime or a DLL copied manually into System32/SysWOW64.",
            ["Reinstall both x86 and x64 Visual C++ Redistributables.", "Never copy DLLs into System32/SysWOW64 manually; remove such copies.", "Check the bitness of the program's DLLs with Dependencies and replace mismatched ones."]),
        e!("ntstatus.dll_init_failed", "Exception", "0xC0000142", "STATUS_DLL_INIT_FAILED", High, "process.crash", hex_pat("C0000142"), 1,
            "A DLL's initialisation routine failed, so the process could not start.",
            "Desktop heap exhaustion (many processes started by a service or scheduled task), a damaged DLL, or security software blocking the load.",
            ["If the process is started by a service or scheduled task, run it interactively to compare.", "Run sfc /scannow and DISM /Online /Cleanup-Image /RestoreHealth.", "Temporarily disable third-party security software to test."]),
        e!("ntstatus.illegal_instruction", "Exception", "0xC000001D", "STATUS_ILLEGAL_INSTRUCTION", High, "process.crash", hex_pat("C000001D"), 1,
            "The CPU was asked to execute an instruction it does not support.",
            "The program (or a library such as a machine-learning or game engine build) requires a newer instruction set, e.g. AVX2 or AVX-512; older CPUs such as 3rd-generation Intel Core (Ivy Bridge) support AVX but not AVX2.",
            ["Check the program's system requirements for AVX2/AVX-512.", "Use a build compiled for your CPU (\"no-AVX2\"/generic build) or a different machine."]),
        e!("ntstatus.in_page_error", "Exception", "0xC0000006", "STATUS_IN_PAGE_ERROR", Critical, "disk.failing", hex_pat("C0000006"), 1,
            "Windows could not read a page of the program or a memory-mapped file from storage.",
            "A failing disk, a disconnected network share or USB drive the program runs from, or storage driver problems.",
            ["Check the System event log for disk errors (events 7, 51, 153, 129).", "Check SMART health (CrystalDiskInfo or Get-PhysicalDisk | Get-StorageReliabilityCounter).", "If the program runs from a network/USB location, copy it locally."]),
        e!("ntstatus.no_memory", "Exception", "0xC0000017", "STATUS_NO_MEMORY", High, "mem.oom", hex_pat("C0000017"), 1,
            "A memory allocation failed.",
            "The process exhausted its address space (32-bit processes are limited to 2-4 GB) or the system ran out of commit (RAM + page file).",
            ["Check committed memory in Task Manager > Performance > Memory.", "Make sure the page file is enabled and system-managed.", "Use the 64-bit build of the program if one exists."]),
        e!("ntstatus.divide_by_zero", "Exception", "0xC0000094", "STATUS_INTEGER_DIVIDE_BY_ZERO", High, "process.crash", hex_pat("C0000094"), 1,
            "Native code divided an integer by zero.", "Missing input validation in the faulting module.", ["Identify the faulting module and update it.", DUMP_STEPS]),
        e!("ntstatus.control_c_exit", "Exception", "0xC000013A", "STATUS_CONTROL_C_EXIT", Info, "", hex_pat("C000013A"), 1,
            "The process was terminated by Ctrl+C, Ctrl+Break or by closing its console window. This is not a crash.",
            "A user or script closed the console window or sent Ctrl+C.", ["No action needed unless the termination was not intended; check who closed the console (scheduled task, script timeout)."]),
        e!("ntstatus.breakpoint", "Exception", "0x80000003", "STATUS_BREAKPOINT", High, "process.crash", hex_pat("80000003"), 1,
            "A breakpoint instruction was hit without a debugger attached, which terminates the process. Release builds use this for failed assertions and some runtime fatal errors.",
            "An assertion or __debugbreak() in the faulting module, or a debug build deployed to production.", ["Check whether a debug build is deployed.", DUMP_STEPS]),
        e!("ntstatus.clr_exception", "Exception", "0xE0434352", ".NET unhandled exception (CLR)", High, "", hex_pat("E0434352"), 1,
            "An unhandled .NET exception terminated the process. 0xE0434352 is only the wrapper code; the real exception type and message are in the '.NET Runtime' event (ID 1026) logged at the same time.",
            "Any unhandled .NET exception: FileNotFoundException for a missing assembly or config file, NullReferenceException, a failed database connection at startup…",
            ["Open Event Viewer > Windows Logs > Application and find the '.NET Runtime' event 1026 with the same timestamp: it contains the exception type and stack trace.", "Fix that exception (LogMind recognises many of them when you add that event's text to the analysis).", "Add global exception logging (AppDomain.UnhandledException / TaskScheduler.UnobservedTaskException) so the cause is logged next time."]),
        e!("ntstatus.cpp_exception", "Exception", "0xE06D7363", "Unhandled C++ exception (MSVC)", High, "process.crash", hex_pat("E06D7363"), 1,
            "A C++ exception (throw) was not caught. 0xE06D7363 ('msc') is the code the Microsoft C++ runtime uses for every C++ throw.",
            "A C++ exception that escaped to the top of a thread, often from a library the application uses.", [DUMP_STEPS, "In WinDbg, .exr -1 then .cxr shows the thrown type; fix or catch it."]),
        e!("ntstatus.access_denied", "NTSTATUS", "0xC0000022", "STATUS_ACCESS_DENIED", High, "fs.permission", hex_pat("C0000022"), 2,
            "The operation was denied by Windows security.", "Missing NTFS permissions, a file locked by policy, or a process without elevation.",
            ["Check the ACL of the target (icacls \"path\").", "Run the operation as the account that owns the resource, or grant least-privilege access."]),
        e!("ntstatus.object_name_not_found", "NTSTATUS", "0xC0000034", "STATUS_OBJECT_NAME_NOT_FOUND", Medium, "fs.not_found", hex_pat("C0000034"), 2,
            "A file, registry key or kernel object with the requested name does not exist.", "Wrong path or name, or an incomplete installation.", ["Verify the name/path in configuration and that the component is installed."]),
        e!("ntstatus.insufficient_resources", "NTSTATUS", "0xC000009A", "STATUS_INSUFFICIENT_RESOURCES", High, "mem.oom", hex_pat("C000009A"), 2,
            "Windows did not have enough system resources (non-paged pool, handles) to complete the operation.", "A driver or service leaking kernel memory or handles.",
            ["Check Task Manager > Details with 'Handles' and 'NP Pool' columns for a process with very high values.", "Update drivers (network, storage, antivirus filter drivers)."]),

        // ───────────── HRESULT / Win32 ─────────────
        e!("hresult.access_denied", "HRESULT", "0x80070005", "E_ACCESSDENIED (Access is denied)", High, "fs.permission", hex_pat("80070005"), 2,
            "Windows refused access to a file, folder, registry key, service or COM object.",
            "The process runs without the required rights (not elevated, service account, IIS application-pool identity), the file is read-only or locked by antivirus/Controlled Folder Access.",
            ["Identify the exact resource: run Process Monitor (Sysinternals) with a filter Result is ACCESS DENIED.", "Grant the running account the minimum required permission (icacls \"path\" /grant \"IIS AppPool\\MyPool:(M)\").", "If Windows Security > Ransomware protection (Controlled Folder Access) is on, allow the application.", "Only run elevated if the operation really requires administrator rights."]),
        e!("hresult.file_not_found", "HRESULT", "0x80070002", "ERROR_FILE_NOT_FOUND", Medium, "fs.not_found", hex_pat("80070002"), 2,
            "The system cannot find the file specified.", "Wrong path, missing deployment file, or a path relative to an unexpected working directory (services start in C:\\Windows\\System32).",
            ["Log or print the full path that is being opened.", "Use paths derived from the application folder (AppContext.BaseDirectory / %~dp0) instead of relative paths."]),
        e!("hresult.path_not_found", "HRESULT", "0x80070003", "ERROR_PATH_NOT_FOUND", Medium, "fs.not_found", hex_pat("80070003"), 2,
            "The system cannot find the path specified: a folder in the path does not exist.", "Missing folder, wrong drive letter, unmapped network drive (mapped drives are per-user and not visible to services).",
            ["Check every folder of the path exists.", "For services and scheduled tasks use UNC paths (\\\\server\\share) instead of mapped drive letters."]),
        e!("hresult.e_fail", "HRESULT", "0x80004005", "E_FAIL (Unspecified error)", Medium, "", hex_pat("80004005"), 5,
            "A generic failure code. It says that something failed, not what.", "Depends on the component; the specific error is usually logged just before or in an inner exception.",
            ["Look at the log lines immediately before this one and at inner exceptions for the specific error.", "Search the component's own log (setup log, CBS.log, application log) for the same timestamp."]),
        e!("hresult.out_of_memory", "HRESULT", "0x8007000E", "E_OUTOFMEMORY", High, "mem.oom", hex_pat("8007000E"), 2,
            "Not enough memory resources are available.", "Process address space or system commit exhausted.", ["Check memory/commit usage in Task Manager; enable a system-managed page file.", "Use a 64-bit build for large workloads."]),
        e!("hresult.invalid_arg", "HRESULT", "0x80070057", "E_INVALIDARG", Medium, "", hex_pat("80070057"), 3,
            "The parameter is incorrect.", "Invalid input passed to an API; for Windows Update/backup often a corrupted component or wrong regional settings.", ["Check the arguments/command line used.", "For Windows Update: run DISM /Online /Cleanup-Image /RestoreHealth, then sfc /scannow."]),
        e!("hresult.disk_full", "HRESULT", "0x80070070", "ERROR_DISK_FULL", Critical, "disk.full", hex_pat("80070070"), 2,
            "There is not enough space on the disk.", "The target volume (often C:) is full: logs, temp files, Windows Update cache, database growth.",
            ["Free space: Settings > System > Storage > Temporary files, or cleanmgr /sageset.", "Find large folders with WinDirStat / TreeSize.", "Add log rotation/retention so it does not happen again."]),
        e!("hresult.sharing_violation", "HRESULT", "0x80070020", "ERROR_SHARING_VIOLATION", High, "fs.locked", hex_pat("80070020"), 2,
            "The process cannot access the file because it is being used by another process.", "Another instance of the program, an editor, antivirus scanning, backup or the search indexer holds the file open.",
            ["Find the locking process: Resource Monitor > CPU > Associated Handles > search the file name (or Sysinternals handle.exe).", "Close it, or retry with a short back-off in the program.", "Exclude build/output folders from antivirus real-time scanning if this happens during builds."]),
        e!("hresult.invalid_data", "HRESULT", "0x8007000D", "ERROR_INVALID_DATA", High, "config.invalid", hex_pat("8007000D"), 2,
            "The data is invalid. In IIS this accompanies HTTP 500.19: web.config is malformed or uses a section from a module that is not installed (URL Rewrite, ASP.NET Core Module).",
            "Malformed XML in web.config, or a config section whose module is missing on this server.",
            ["Validate web.config as XML (LogMind analyzes it if you add it).", "Install the module the configuration uses: URL Rewrite, or the .NET Hosting Bundle for <aspNetCore>.", "Run iisreset after installing modules."]),
        e!("hresult.lock_violation", "HRESULT", "0x80070021", "ERROR_LOCK_VIOLATION", High, "config.invalid", hex_pat("80070021"), 2,
            "A lock violation. In IIS (500.19) it means web.config overrides a section that is locked at server level.",
            "The configuration section is locked in applicationHost.config (overrideModeDefault=\"Deny\").",
            ["Unlock the section: %windir%\\system32\\inetsrv\\appcmd unlock config -section:system.webServer/handlers (use the section named in the error).", "Or move the setting to server level."]),
        e!("hresult.service_disabled", "HRESULT", "0x80070422", "ERROR_SERVICE_DISABLED", High, "service.failed", hex_pat("80070422"), 2,
            "The service cannot be started because it is disabled (or has no enabled devices).", "A required service (often Windows Update, BITS, or Windows Installer) was disabled by a tweak tool or policy.",
            ["Open services.msc, find the service named in the log and set Startup type to Manual or Automatic.", "Check whether a group policy or 'debloat' tool disables it again."]),
        e!("hresult.rpc_unavailable", "HRESULT", "0x800706BA", "RPC_S_SERVER_UNAVAILABLE", High, "net.connection_refused", hex_pat("800706BA"), 2,
            "The RPC server is unavailable: the remote computer could not be reached over RPC.", "Remote host offline or wrong name, firewall blocking TCP 135 and the dynamic RPC range, or the target service not running.",
            ["Test-NetConnection host -Port 135.", "Check the Windows Firewall rules for 'Remote Service Management'/WMI on the target.", "Verify DNS resolves the right host (Resolve-DnsName)."]),
        e!("hresult.name_not_resolved", "HRESULT", "0x80072EE7", "WININET_E_NAME_NOT_RESOLVED", High, "dns.failure", hex_pat("80072EE7"), 2,
            "The server name or address could not be resolved.", "No internet/DNS, a wrong proxy, or DNS filtering.", ["Resolve-DnsName the host from the same machine and account.", "Check proxy settings (netsh winhttp show proxy for services)."]),
        e!("hresult.cannot_connect", "HRESULT", "0x80072EFD", "WININET_E_CANNOT_CONNECT", High, "net.connection_refused", hex_pat("80072EFD"), 2,
            "A connection with the server could not be established.", "Firewall/proxy blocking outbound HTTPS, server down, or no network.", ["Test-NetConnection host -Port 443.", "Check firewall, proxy (netsh winhttp show proxy) and VPN."]),
        e!("hresult.timeout", "HRESULT", "0x80072EE2", "WININET_E_TIMEOUT", Medium, "net.timeout", hex_pat("80072EE2"), 2,
            "The operation timed out.", "Slow or filtered network path, proxy issues.", ["Check connectivity and proxy; retry on another network to isolate."]),
        e!("hresult.secure_failure", "HRESULT", "0x80072F8F", "ERROR_INTERNET_SECURE_FAILURE", High, "tls.failure", hex_pat("80072F8F"), 2,
            "A security (TLS/certificate) error occurred while connecting.", "Wrong system date/time (very common), TLS 1.2 disabled on older Windows, an intercepting proxy/antivirus certificate, or missing root certificates.",
            ["Check the system date, time and time zone first.", "On Windows 7/Server 2008 R2 enable TLS 1.2 (KB3140245) and update root certificates.", "Test with Invoke-WebRequest https://host to see the certificate error."]),
        e!("hresult.wsa_timeout", "HRESULT", "0x8007274C", "WSAETIMEDOUT", Medium, "net.timeout", hex_pat("8007274C"), 2,
            "A connection attempt failed because the remote party did not respond in time.", "Host unreachable, firewall silently dropping packets, wrong port.", ["Test-NetConnection host -Port N.", "Check firewall rules on both sides."]),
        e!("hresult.wsa_refused", "HRESULT", "0x8007274D", "WSAECONNREFUSED", High, "net.connection_refused", hex_pat("8007274D"), 2,
            "No connection could be made because the target machine actively refused it: nothing listens on that port.", "Service not running, wrong port, or the service bound to 127.0.0.1 only.",
            ["Check the service is running and listening: netstat -ano | findstr :PORT.", "Verify the configured host/port."]),
        e!("hresult.mod_not_found", "HRESULT", "0x8007007E", "ERROR_MOD_NOT_FOUND", High, "dep.missing", hex_pat("8007007E"), 2,
            "The specified module could not be found: a DLL (or one of its dependencies) is missing.", "Missing Visual C++ runtime or native dependency; for Python 'DLL load failed' the same.",
            ["Install the x86 and x64 Visual C++ Redistributables.", "Use Dependencies (lucasg) on the DLL named in the error to find which dependency is missing."]),
        e!("hresult.bad_exe_format", "HRESULT", "0x800700C1", "ERROR_BAD_EXE_FORMAT", High, "dep.missing", hex_pat("800700C1"), 2,
            "%1 is not a valid Win32 application: the file is for another architecture or corrupted.", "A 64-bit binary on 32-bit Windows, an ARM binary, a 32/64-bit mismatch with a loaded DLL, or a truncated download.",
            ["Download the build that matches the system (Settings > System > About > System type).", "Re-download the file and verify its checksum."]),
        e!("hresult.incorrect_format", "HRESULT", "0x8007000B", "ERROR_BAD_FORMAT (BadImageFormatException)", High, "dep.missing", hex_pat("8007000B"), 2,
            "An attempt was made to load a program with an incorrect format: 32-bit/64-bit mismatch between a process and an assembly or native DLL.",
            "A .NET project set to x86/x64 loading a native DLL of the other bitness, or an IIS application pool with 'Enable 32-Bit Applications' set wrongly.",
            ["Align the platform target (Any CPU/x86/x64) with the native DLLs you ship.", "In IIS check Application Pool > Advanced Settings > Enable 32-Bit Applications."]),
        e!("hresult.assembly_mismatch", ".NET", "0x80131040", "FileLoadException (assembly manifest does not match)", High, "dep.missing", hex_pat("80131040"), 2,
            "The located assembly's manifest definition does not match the assembly reference: a different version of a DLL was found than the one referenced.",
            "Two packages depend on different versions of the same assembly and no binding redirect exists (.NET Framework), or a stale DLL in the output folder.",
            ["For .NET Framework, add/refresh binding redirects (AutoGenerateBindingRedirects in the project, or Update-Package -Reinstall).", "Clean the bin/obj folders and rebuild.", "Check fuslogvw.exe (Assembly Binding Log Viewer) for the exact version requested."]),
        e!("hresult.logon_failure", "HRESULT", "0x8007052E", "ERROR_LOGON_FAILURE", High, "auth.failed", hex_pat("8007052E"), 2,
            "The user name or password is incorrect.", "Wrong or expired credentials stored for a service, scheduled task, mapped drive or IIS application pool.",
            ["Update the stored password (services.msc > Log On, Task Scheduler, IIS application pool identity, Credential Manager)."]),
        e!("hresult.cert_untrusted_root", "HRESULT", "0x800B0109", "CERT_E_UNTRUSTEDROOT", High, "tls.failure", hex_pat("800B0109"), 2,
            "A certificate chain processed, but terminated in a root certificate which is not trusted.", "Self-signed or internal CA certificate not installed, or an intercepting proxy.",
            ["Install the issuing root CA into Trusted Root Certification Authorities (certlm.msc) — only if you trust it.", "Update root certificates on the machine."]),
        e!("hresult.cert_expired", "HRESULT", "0x800B0101", "CERT_E_EXPIRED", High, "tls.failure", hex_pat("800B0101"), 2,
            "A required certificate is not within its validity period.", "The certificate expired, or the system clock is wrong.", ["Check the system date/time.", "Renew/replace the certificate."]),
        e!("hresult.io_device", "HRESULT", "0x8007045D", "ERROR_IO_DEVICE", Critical, "disk.failing", hex_pat("8007045D"), 2,
            "The request could not be performed because of an I/O device error.", "A failing disk, cable or USB enclosure, or an unstable storage driver.",
            ["Back up important data now.", "Check SMART health (CrystalDiskInfo) and the System log for disk events 7/51/153.", "Replace the cable/enclosure or the disk."]),
        e!("hresult.crc", "HRESULT", "0x80070017", "ERROR_CRC (Data error, cyclic redundancy check)", Critical, "disk.failing", hex_pat("80070017"), 2,
            "Data read from the device failed its checksum.", "Bad sectors, a failing disk or damaged removable media.", ["Back up data immediately.", "Run chkdsk X: /r on the volume (it may take hours) and check SMART health."]),
        // Windows Update / servicing
        e!("wu.source_missing", "Windows Update", "0x800F081F", "CBS_E_SOURCE_MISSING", High, "", hex_pat("800F081F"), 2,
            "The source files needed to install a feature or update could not be found (classic case: enabling .NET Framework 3.5).",
            "Windows Update is unreachable or blocked by WSUS policy, and no local source was given.",
            ["Mount the matching Windows ISO and run: DISM /Online /Enable-Feature /FeatureName:NetFx3 /All /Source:D:\\sources\\sxs /LimitAccess (replace D: with the ISO drive).", "Or allow the PC to download from Windows Update: gpedit > Computer Configuration > Administrative Templates > System > 'Specify settings for optional component installation and component repair'."]),
        e!("wu.component_store_corrupt", "Windows Update", "0x80073712", "ERROR_SXS_COMPONENT_STORE_CORRUPT", High, "", hex_pat("80073712"), 2,
            "The Windows component store is corrupted, so updates cannot be installed.", "Interrupted updates, disk errors or aggressive cleanup tools.",
            ["Run in an elevated prompt: DISM /Online /Cleanup-Image /RestoreHealth", "Then: sfc /scannow", "Restart and retry Windows Update."]),
        e!("wu.proxy_name", "Windows Update", "0x8024402C", "WU_E_PT_WINHTTP_NAME_NOT_RESOLVED", High, "dns.failure", hex_pat("8024402C"), 2,
            "Windows Update could not resolve the update server name.", "Wrong proxy for WinHTTP, DNS problems, or a WSUS server name that no longer exists.",
            ["netsh winhttp show proxy (reset with netsh winhttp reset proxy if wrong).", "Check the WSUS policy (HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate)."]),
        e!("wu.install_failure", "Windows Installer", "0x80070643", "ERROR_INSTALL_FAILURE (fatal error during installation)", High, "install.failed", hex_pat("80070643"), 2,
            "A fatal error occurred during installation (the HRESULT form of MSI error 1603). For Windows Update KB5034441 it is the known 'WinRE partition too small' failure.",
            "An installer custom action failed, files were locked, or (KB5034441) the recovery partition lacks space.",
            ["Find the installer log and search for 'Return value 3': the real error is in the lines just above it.", "For KB5034441: follow Microsoft's instructions to resize the WinRE partition, or hide the update."]),
        e!("wu.upgrade_driver_rollback", "Windows Update", "0xC1900101", "Feature update rolled back (driver)", High, "", hex_pat("C1900101"), 2,
            "A Windows feature upgrade failed and was rolled back, almost always because of a driver.",
            "Incompatible or outdated drivers (storage, network, graphics, antivirus filter drivers), or external devices attached during upgrade.",
            ["Disconnect non-essential USB devices and uninstall third-party antivirus before retrying.", "Update storage, network and graphics drivers from the vendor.", "Read C:\\$WINDOWS.~BT\\Sources\\Panther\\setuperr.log for the failing driver."]),
        e!("appx.conflict", "App installer", "0x80073CF3", "ERROR_INSTALL_RESOLVE_DEPENDENCY_FAILED", Medium, "dep.missing", hex_pat("80073CF3"), 2,
            "The app package failed update, dependency or conflict validation.", "A required framework package (VCLibs, .NET Native, WindowsAppRuntime) is missing or a conflicting version is installed.",
            ["Install the dependency packages shipped with the app (Add-AppxPackage the Dependencies folder first).", "Remove the conflicting version: Get-AppxPackage *name* | Remove-AppxPackage."]),

        // ───────────── Stop codes (blue screens) ─────────────
        e!("bugcheck.irql", "Stop code", "0x0000000A", "IRQL_NOT_LESS_OR_EQUAL", Critical, "win.bugcheck", bugcheck_pat(0xA, "IRQL_NOT_LESS_OR_EQUAL"), 1,
            "A kernel-mode driver accessed paged or invalid memory at a raised interrupt level and Windows stopped to protect data.", "A faulty or outdated driver; less often faulty RAM.",
            ["Open the minidump (C:\\Windows\\Minidump) in WinDbg (!analyze -v) or BlueScreenView to see the driver named.", "Update or roll back that driver (network, Wi-Fi, graphics, antivirus and VPN drivers are frequent).", "If no driver is named, test RAM with Windows Memory Diagnostic or MemTest86."]),
        e!("bugcheck.driver_irql", "Stop code", "0x000000D1", "DRIVER_IRQL_NOT_LESS_OR_EQUAL", Critical, "win.bugcheck", bugcheck_pat(0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL"), 1,
            "A driver accessed invalid memory at a raised IRQL. The blue screen usually names the driver file (e.g. tcpip.sys, a Wi-Fi .sys).", "A buggy or outdated driver, frequently network, VPN or antivirus.",
            ["Note the .sys file shown on the blue screen or in the dump.", "Update that driver from the hardware vendor (not only Windows Update), or uninstall the related software.", "Run Driver Verifier only if the culprit stays unknown (advanced; can cause boot loops)."]),
        e!("bugcheck.kmode_exception", "Stop code", "0x0000001E", "KMODE_EXCEPTION_NOT_HANDLED", Critical, "win.bugcheck", bugcheck_pat(0x1E, "KMODE_EXCEPTION_NOT_HANDLED"), 1,
            "A kernel-mode program generated an exception the error handler did not catch.", "Faulty driver, or hardware/firmware incompatibility.", ["Identify the driver in the dump and update it.", "Update BIOS/UEFI and chipset drivers."]),
        e!("bugcheck.ntfs", "Stop code", "0x00000024", "NTFS_FILE_SYSTEM", Critical, "disk.failing", bugcheck_pat(0x24, "NTFS_FILE_SYSTEM"), 1,
            "A problem occurred in the NTFS file-system driver.", "File-system corruption or a failing disk.", ["Back up data.", "Run chkdsk C: /f /r (schedules at next boot).", "Check disk SMART health."]),
        e!("bugcheck.system_service_exception", "Stop code", "0x0000003B", "SYSTEM_SERVICE_EXCEPTION", Critical, "win.bugcheck", bugcheck_pat(0x3B, "SYSTEM_SERVICE_EXCEPTION"), 1,
            "An exception happened while executing a system routine that transitions from user to kernel mode.", "Graphics drivers, antivirus, or corrupted system files.", ["Update the graphics driver (use DDU for a clean reinstall).", "Run sfc /scannow and DISM /Online /Cleanup-Image /RestoreHealth."]),
        e!("bugcheck.page_fault_nonpaged", "Stop code", "0x00000050", "PAGE_FAULT_IN_NONPAGED_AREA", Critical, "win.bugcheck", bugcheck_pat(0x50, "PAGE_FAULT_IN_NONPAGED_AREA"), 1,
            "Invalid system memory was referenced.", "Faulty RAM, a buggy driver, or antivirus.", ["Run Windows Memory Diagnostic / MemTest86.", "Update the driver named in the dump; uninstall recently added drivers/software."]),
        e!("bugcheck.kernel_data_inpage", "Stop code", "0x0000007A", "KERNEL_DATA_INPAGE_ERROR", Critical, "disk.failing", bugcheck_pat(0x7A, "KERNEL_DATA_INPAGE_ERROR"), 1,
            "Kernel data could not be read from the page file: a storage read failed.", "Failing disk, loose SATA cable, storage controller driver, or bad RAM.",
            ["Back up data.", "Check SMART health and the System log for disk errors.", "Reseat/replace the SATA cable; update the storage controller driver."]),
        e!("bugcheck.inaccessible_boot", "Stop code", "0x0000007B", "INACCESSIBLE_BOOT_DEVICE", Critical, "win.bugcheck", bugcheck_pat(0x7B, "INACCESSIBLE_BOOT_DEVICE"), 1,
            "Windows lost access to the system partition during startup.", "SATA mode changed in BIOS (AHCI/RAID/IDE), a storage driver update, a failed update, or disk failure.",
            ["Revert any BIOS SATA mode change.", "Boot Windows Recovery > Startup Repair, or uninstall the latest update from Advanced options.", "Check the disk in another PC if the problem persists."]),
        e!("bugcheck.thread_exception", "Stop code", "0x0000007E", "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", Critical, "win.bugcheck", bugcheck_pat(0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED"), 1,
            "A system thread generated an exception that was not handled; the blue screen often names the driver.", "Incompatible or outdated drivers, frequently graphics.", ["Update or roll back the named driver; boot in Safe Mode if Windows cannot start."]),
        e!("bugcheck.kernel_trap", "Stop code", "0x0000007F", "UNEXPECTED_KERNEL_MODE_TRAP", Critical, "win.bugcheck", bugcheck_pat(0x7F, "UNEXPECTED_KERNEL_MODE_TRAP"), 1,
            "The CPU generated a trap the kernel could not handle.", "Hardware problems: overheating, overclocking, faulty RAM or CPU, power supply.", ["Remove overclocks and check temperatures (HWiNFO).", "Test RAM; check the power supply."]),
        e!("bugcheck.driver_power_state", "Stop code", "0x0000009F", "DRIVER_POWER_STATE_FAILURE", Critical, "win.bugcheck", bugcheck_pat(0x9F, "DRIVER_POWER_STATE_FAILURE"), 1,
            "A driver did not complete a power transition (sleep, hibernate, resume) in time.", "Network, USB, graphics or storage drivers with power-management bugs.",
            ["Update chipset, network and graphics drivers.", "Temporarily disable Fast Startup and 'Allow the computer to turn off this device to save power' for the suspect device."]),
        e!("bugcheck.critical_process_died", "Stop code", "0x000000EF", "CRITICAL_PROCESS_DIED", Critical, "win.bugcheck", bugcheck_pat(0xEF, "CRITICAL_PROCESS_DIED"), 1,
            "A process essential to Windows (csrss, wininit, smss…) terminated.", "Corrupted system files, disk failure, or malware/security software interference.",
            ["Run sfc /scannow and DISM /Online /Cleanup-Image /RestoreHealth (from Safe Mode or WinRE if needed).", "Check the disk's health.", "Uninstall recently installed security software or drivers."]),
        e!("bugcheck.critical_object_termination", "Stop code", "0x000000F4", "CRITICAL_OBJECT_TERMINATION", Critical, "disk.failing", bugcheck_pat(0xF4, "CRITICAL_OBJECT_TERMINATION"), 1,
            "A critical process or thread exited unexpectedly — very often because its code could not be read from disk.", "Failing disk or SSD firmware, loose cable.", ["Back up data; check SMART health; update SSD firmware."]),
        e!("bugcheck.clock_watchdog", "Stop code", "0x00000101", "CLOCK_WATCHDOG_TIMEOUT", Critical, "win.bugcheck", bugcheck_pat(0x101, "CLOCK_WATCHDOG_TIMEOUT"), 1,
            "A processor core stopped responding to clock interrupts.", "CPU instability (overclock, undervolt, overheating), BIOS bugs.", ["Reset BIOS to defaults, remove overclock, update BIOS.", "Check CPU temperatures under load."]),
        e!("bugcheck.video_tdr", "Stop code", "0x00000116", "VIDEO_TDR_FAILURE", Critical, "win.bugcheck", bugcheck_pat(0x116, "VIDEO_TDR_FAILURE"), 1,
            "The graphics driver stopped responding and could not be recovered (Timeout Detection and Recovery failed).", "Graphics driver bugs, GPU overheating/overclocking, insufficient power.",
            ["Clean-install the latest GPU driver (Display Driver Uninstaller, then the vendor driver).", "Remove GPU overclocks; check temperatures and power connectors."]),
        e!("bugcheck.whea", "Stop code", "0x00000124", "WHEA_UNCORRECTABLE_ERROR", Critical, "hw.failure", bugcheck_pat(0x124, "WHEA_UNCORRECTABLE_ERROR"), 1,
            "The hardware reported an uncorrectable error (CPU, memory, PCIe bus).", "Hardware fault or instability: overclock/XMP, voltage, overheating, failing component.",
            ["Disable overclocks and XMP/EXPO memory profiles; reset BIOS to defaults.", "Check temperatures and the PSU.", "Look at WHEA-Logger events in the System log to see which component reported it."]),
        e!("bugcheck.dpc_watchdog", "Stop code", "0x00000133", "DPC_WATCHDOG_VIOLATION", Critical, "win.bugcheck", bugcheck_pat(0x133, "DPC_WATCHDOG_VIOLATION"), 1,
            "A driver spent too long at DISPATCH level. Classic cause: the SATA AHCI driver (iaStorA.sys) or SSD firmware.", "Storage controller driver or SSD firmware issues; sometimes other drivers.",
            ["Update SSD firmware and the storage controller driver (or switch to the Microsoft 'Standard SATA AHCI Controller' driver).", "Update chipset drivers."]),
        e!("bugcheck.kernel_security_check", "Stop code", "0x00000139", "KERNEL_SECURITY_CHECK_FAILURE", Critical, "win.bugcheck", bugcheck_pat(0x139, "KERNEL_SECURITY_CHECK_FAILURE"), 1,
            "The kernel detected corruption of a critical data structure.", "Incompatible drivers, faulty RAM, corrupted system files.", ["Update drivers; run memory diagnostics; run sfc /scannow."]),
        e!("bugcheck.memory_management", "Stop code", "0x0000001A", "MEMORY_MANAGEMENT", Critical, "hw.failure", bugcheck_pat(0x1A, "MEMORY_MANAGEMENT"), 1,
            "A severe memory-management error occurred.", "Faulty RAM (most common), driver bugs, or disk problems with the page file.", ["Test RAM with MemTest86 (several passes); test modules one by one.", "Disable XMP; update BIOS."]),
        e!("bugcheck.unexpected_store", "Stop code", "0x00000154", "UNEXPECTED_STORE_EXCEPTION", Critical, "disk.failing", bugcheck_pat(0x154, "UNEXPECTED_STORE_EXCEPTION"), 1,
            "The memory store component hit an unexpected exception, usually while reading compressed memory from disk.", "Failing SSD/HDD, outdated storage drivers, antivirus.", ["Check disk SMART health; update SSD firmware and storage drivers."]),
        e!("bugcheck.bad_pool", "Stop code", "0x00000019", "BAD_POOL_HEADER", Critical, "win.bugcheck", bugcheck_pat(0x19, "BAD_POOL_HEADER"), 1,
            "A kernel pool allocation is corrupted.", "A driver corrupting memory (antivirus, VPN, older hardware drivers) or faulty RAM.", ["Update/uninstall recently installed drivers and security software; test RAM."]),

        // ───────────── Event Viewer events ─────────────
        e!("event.kernel_power_41", "Windows Event", "Event 41 (Kernel-Power)", "Unexpected reboot", Critical, "win.unexpected_shutdown", s(r"(?i)(Kernel-Power.{0,80}\b41\b|\b41\b.{0,80}Kernel-Power|rebooted without cleanly shutting down)"), 2,
            "The system rebooted without cleanly shutting down first: it lost power, hung hard, or crashed so badly that no dump was written. Event 41 only records *that* it happened, not why.",
            "Power loss or an unstable power supply, overheating, a hard hang (GPU/driver), a pressed reset button, or a blue screen (then BugcheckCode in the event is non-zero).",
            ["Open the event's Details tab: BugcheckCode ≠ 0 means a blue screen happened (look up that stop code); 0 means power loss or hard hang.", "Check temperatures and the power supply; test on a different outlet/UPS.", "Look at events just before the reboot (disk, WHEA, display driver) for the trigger."]),
        e!("event.unexpected_shutdown_6008", "Windows Event", "Event 6008 (EventLog)", "Unexpected shutdown", High, "win.unexpected_shutdown", s(r"(?i)(previous system shutdown at .{0,60} was unexpected|EventLog.{0,40}\b6008\b)"), 2,
            "Windows recorded at startup that the previous shutdown was unexpected.", "The same as Kernel-Power 41: power loss, hard hang or crash.", ["Correlate with Kernel-Power 41 and BugCheck 1001 events at the same time."]),
        e!("event.bugcheck_1001", "Windows Event", "Event 1001 (BugCheck)", "Rebooted from a blue screen", Critical, "win.bugcheck", s(r"(?i)(rebooted from a bugcheck|The bugcheck was:)"), 2,
            "The computer rebooted from a blue screen. The event text contains the stop code and the location of the memory dump.", "See the stop code in the message.",
            ["Read the bugcheck code in the message (LogMind explains common stop codes when present).", "Analyze the dump named in the event (C:\\Windows\\MEMORY.DMP or Minidump) with WinDbg !analyze -v."]),
        e!("event.disk_bad_block", "Windows Event", "Event 7 (Disk)", "Bad block on disk", Critical, "disk.failing", s(r"(?i)(\\Device\\Harddisk\d+\\DR\d+,? has a bad block|has a bad block)"), 1,
            "The disk reported a sector it cannot read. This is a hardware failure indicator; data on that sector may already be lost.",
            "A disk that is starting to fail (more bad blocks will follow), or a bad cable/enclosure.",
            ["Back up all important data from this disk now.", "Check SMART status (CrystalDiskInfo or Get-PhysicalDisk | Get-StorageReliabilityCounter).", "Replace the disk; chkdsk /r only marks sectors, it does not repair hardware."]),
        e!("event.disk_retried", "Windows Event", "Event 153 / 129 (Disk / storahci)", "Disk I/O retried or reset", High, "disk.failing", s(r"(?i)(IO operation at logical block address .{0,60} was retried|Reset to device, \\Device\\RaidPort\d+, was issued)"), 1,
            "Storage I/O timed out and was retried, or the controller reset the device. Applications freeze for seconds while this happens.",
            "Failing disk, SATA cable, power-saving (link power management) bugs, outdated SSD firmware or storage driver.",
            ["Check SMART health and SSD firmware updates.", "Replace the SATA cable or use another port.", "Update the storage controller driver; disable aggressive link power management in the power plan as a test."]),
        e!("event.ntfs_corrupt", "Windows Event", "Event 55 / 98 (Ntfs)", "File system corruption", High, "disk.failing", s(r"(?i)(file system structure on the disk is corrupt|Volume .{0,40} needs to be taken offline to perform a Full Chkdsk)"), 1,
            "NTFS detected corruption in the file system structure.", "Unsafe shutdowns, failing storage, or driver bugs.", ["Back up data.", "Run chkdsk X: /f (schedule at reboot for C:).", "Check disk health."]),
        e!("event.app_crash_1000", "Windows Event", "Event 1000 (Application Error)", "Application crash", High, "process.crash", s(r"(?i)(Faulting application name:|Application Error.{0,40}\b1000\b)"), 4,
            "An application crashed. The event names the faulting application, the faulting module (the DLL where the crash occurred) and the exception code.",
            "See the exception code and faulting module in the event.",
            ["Read 'Faulting module name' and 'Exception code' (LogMind explains the code when present in the text).", "If the faulting module is not part of the application, update/remove the software it belongs to.", DUMP_STEPS]),
        e!("event.app_hang_1002", "Windows Event", "Event 1002 (Application Hang)", "Application hang", Medium, "", s(r"(?i)(stopped interacting with Windows and was closed|Application Hang.{0,40}\b1002\b)"), 4,
            "The application stopped responding and was closed by the user or Windows.", "A blocked UI thread: slow network/disk I/O, a deadlock, or heavy work on the UI thread.",
            ["Reproduce the hang and create a dump from Task Manager (right-click > Create dump file) while it is frozen.", "Check for network drives or disks that respond slowly (disk events 153/129)."]),
        e!("event.dotnet_1026", "Windows Event", "Event 1026 (.NET Runtime)", "Unhandled .NET exception", High, "", s(r"(?i)(The process was terminated due to an unhandled exception|\.NET Runtime.{0,40}\b1026\b)"), 3,
            "A .NET application terminated because of an unhandled exception. The event contains the exception type and stack trace.",
            "The exception listed under 'Exception Info'.", ["Read 'Exception Info' and the stack trace in the event.", "Fix or handle that exception; add logging for unhandled exceptions."]),
        e!("event.scm_failed_start", "Windows Event", "Event 7000 / 7009 / 7011 (Service Control Manager)", "Service failed to start", High, "service.failed", s(r"(?i)(service failed to start due to the following error|A timeout was reached \(\d+ milliseconds\) while waiting for the .{0,80} service to connect|Timeout \(\d+ milliseconds\) waiting for a transaction response)"), 2,
            "A Windows service did not start (or did not report 'running' within 30 seconds).",
            "Wrong service account/password, missing executable or dependency, a slow-starting service exceeding the 30 s timeout, or a crash at startup.",
            ["Read the error text in the event (e.g. 'The service did not start due to a logon failure').", "Check the service's Log On account and its dependencies in services.msc.", "For timeouts: look at the service's own log for slow startup steps; increase ServicesPipeTimeout only as a last resort."]),
        e!("event.scm_terminated", "Windows Event", "Event 7023 / 7031 / 7034 (Service Control Manager)", "Service terminated unexpectedly", High, "service.failed", s(r"(?i)(service terminated unexpectedly|service terminated with the following (service-specific )?error)"), 2,
            "A Windows service stopped unexpectedly (crash or fatal error).", "A crash inside the service process (look for Application Error 1000 at the same time) or a fatal error it reported.",
            ["Correlate with Application Error 1000 / .NET Runtime 1026 events at the same timestamp.", "Configure the Recovery tab (restart the service) as a mitigation, not a fix."]),
        e!("event.dcom_10016", "Windows Event", "Event 10016 (DistributedCOM)", "DCOM permission warning (usually benign)", Info, "", s(r"(?i)(application-specific permission settings do not grant Local (Activation|Launch) permission|DistributedCOM.{0,40}\b10016\b)"), 2,
            "A component asked for DCOM activation permissions it does not have. Microsoft documents that these events are expected and can be ignored when no feature is broken.",
            "Built-in Windows components requesting permissions by design.", ["No action needed unless a specific feature fails at the same time. Do not change DCOM permissions to silence it."]),
        e!("event.failed_logon_4625", "Windows Event", "Event 4625 (Security)", "Failed logon", Medium, "auth.failed", s(r"(?i)(An account failed to log on|Audit Failure.{0,60}\b4625\b)"), 2,
            "A logon attempt failed. Many of these in a short time from one source address indicate password guessing (e.g. against exposed RDP).",
            "Wrong stored credentials (service, mapped drive, scheduled task) or a brute-force attack.",
            ["Check 'Source Network Address' and 'Account Name' in the events.", "If the source is external, do not expose RDP to the internet; use VPN, account lockout policy and Network Level Authentication.", "If it is internal, update the stale stored credential."]),
        e!("event.whea", "Windows Event", "WHEA-Logger", "Hardware error reported", High, "hw.failure", s(r"(?i)(WHEA-Logger|A (corrected|fatal) hardware error has occurred)"), 2,
            "The hardware reported an error (corrected or fatal) for the CPU, memory or PCIe bus.", "Unstable overclock/XMP, failing hardware, PCIe link problems (often GPU or NVMe).",
            ["Read the component in the event (Processor APIC ID, PCI Express Root Port, Memory).", "Remove overclocks/XMP; update BIOS and chipset drivers; reseat the device."]),
        e!("event.schannel", "Windows Event", "Schannel 36887 / 36874", "TLS handshake failure", Medium, "tls.failure", s(r"(?i)(A fatal alert was received from the remote endpoint|An TLS \d\.\d connection request was received from a remote client application, but none of the cipher suites)"), 2,
            "A TLS connection failed during the handshake (alert received, or no common protocol/cipher).", "Protocol/cipher mismatch (TLS 1.0/1.1 disabled on one side), certificate problems, or harmless probing.",
            ["Check which application makes the connection at that time.", "Make sure both sides support TLS 1.2+ with common cipher suites."]),

        // ───────────── Windows Installer (MSI) ─────────────
        e!("msi.1603", "Windows Installer", "1603", "Fatal error during installation", High, "install.failed", s(r"(?i)(\berror(?: code)?[: ]+1603\b|returning 1603\b|exit code[: ]+1603\b|0x00000643\b)"), 2,
            "The installation failed with a generic fatal error. 1603 itself does not say why.",
            "A custom action failed, the target folder is encrypted/compressed or on a mapped drive, files are locked, the SYSTEM account lacks permissions, or a pending reboot blocks the install.",
            ["Run the installer with logging: msiexec /i package.msi /L*V C:\\temp\\install.log", "Open the log and search for 'Return value 3': the lines just above it contain the real error (LogMind highlights them when you analyze the log).", "Restart Windows to clear pending operations, then retry.", "Make sure SYSTEM has Full Control on the target folder and %TEMP%."]),
        e!("msi.1618", "Windows Installer", "1618", "Another installation is already in progress", Medium, "", s(r"(?i)(\berror(?: code)?[: ]+1618\b|another installation is already in progress|returning 1618\b)"), 2,
            "Windows Installer allows one installation at a time; another one is running.", "A Windows Update, another installer, or a stuck msiexec.exe process.", ["Wait for other installations to finish (check for msiexec.exe in Task Manager).", "If msiexec.exe is stuck, restart the computer and retry."]),
        e!("msi.1619", "Windows Installer", "1619", "Package could not be opened", Medium, "", s(r"(?i)(\berror(?: code)?[: ]+1619\b|This installation package could not be opened)"), 2,
            "The installer package could not be opened: wrong path, incomplete download or blocked file.", "Truncated download, network path not accessible to SYSTEM, or the file is blocked (Mark of the Web).",
            ["Re-download and verify the checksum.", "Copy the .msi to a local folder; right-click > Properties > Unblock."]),
        e!("msi.1638", "Windows Installer", "1638", "Another version is already installed", Medium, "", s(r"(?i)(\berror(?: code)?[: ]+1638\b|Another version of this product is already installed)"), 2,
            "Another version of the product is already installed and this package cannot upgrade it.", "Same product code with a different version, or a broken previous install.", ["Uninstall the existing version first (Settings > Apps), then install.", "If uninstall fails, use Microsoft's 'Program Install and Uninstall troubleshooter'."]),
        e!("msi.2503", "Windows Installer", "2502 / 2503", "Called RunScript / InstallFinalize when not marked in progress", Medium, "fs.permission", s(r"(?i)(\b(?:error|internal error)[: ]+250[23]\b)"), 2,
            "An internal installer error that in practice almost always means insufficient permissions on C:\\Windows\\Temp.", "Wrong permissions on the Windows Temp folder or running from a non-elevated context.",
            ["Run the installer from an elevated Command Prompt: msiexec /i \"path\\package.msi\".", "Give Full Control on C:\\Windows\\Temp to SYSTEM and Administrators."]),
        e!("msi.1722", "Windows Installer", "1722", "Custom action program failed", High, "install.failed", s(r"(?i)(\berror[: ]+1722\b|program run as part of the setup did not finish as expected)"), 2,
            "A program run by the installer (custom action) failed.", "A missing prerequisite (.NET, VC++ runtime), a script error, or antivirus blocking the action.",
            ["In the verbose log, find the custom action name just above 'Return value 3'.", "Install the prerequisites named in the vendor's documentation and retry."]),
        e!("msi.1920", "Windows Installer", "1920 / 1923", "Service failed to start / install", High, "service.failed", s(r"(?i)(\berror[: ]+192[03]\b|Service .{0,80} failed to start\. Verify that you have sufficient privileges)"), 2,
            "The installer could not install or start a Windows service.", "The service account lacks 'Log on as a service', a dependency is missing, or the service crashes on start.",
            ["Check the System log for Service Control Manager events at the same time.", "Grant 'Log on as a service' to the account (secpol.msc > User Rights Assignment)."]),
        e!("msi.return_value_3", "Windows Installer", "Return value 3", "Installer action failed", High, "install.failed", s(r"(?i)\bReturn value 3\b"), 1,
            "An installer action failed. In a verbose MSI log, 'Return value 3' marks the failing action; the actual error is in the lines directly above it.",
            "See the lines above this one (custom action output, 'Error 1xxx' or a failing command).",
            ["Read the 10-20 lines above 'Return value 3' (LogMind shows them as context).", "Look up the error code found there; fix the prerequisite or permission it names.", "Re-run with msiexec /L*V to confirm."]),
        e!("msi.reboot_required", "Windows Installer", "3010 / 1641", "Restart required (success)", Info, "", s(r"(?i)(\b(?:error|exit|return) ?code[: ]+(3010|1641)\b|returning (3010|1641)\b)"), 2,
            "The installation succeeded but requires a restart. Deployment tools sometimes report this as a failure.", "Files in use were scheduled for replacement at reboot.", ["Restart the computer; treat 3010/1641 as success in deployment scripts."]),

        // ───────────── IIS / ASP.NET Core hosting ─────────────
        e!("iis.500_30", "IIS / ASP.NET Core", "HTTP 500.30", "ASP.NET Core app failed to start", High, "process.crash", s(r"(?i)(500\.30\b|ASP\.NET Core app failed to start)"), 1,
            "The ASP.NET Core application threw during startup inside IIS (in-process hosting).", "An exception in Program.cs/Startup: missing configuration or connection string, an unreachable database, missing files, wrong permissions for the app-pool identity.",
            ["Enable stdout logging in web.config (<aspNetCore stdoutLogEnabled=\"true\" stdoutLogFile=\".\\logs\\stdout\">) and create the logs folder, then reload the site and read the log.", "Check the Application event log for 'IIS AspNetCore Module V2' events.", "Run the app from a console on the server (dotnet MyApp.dll) to see the exception directly."]),
        e!("iis.500_31", "IIS / ASP.NET Core", "HTTP 500.31", "Failed to load ASP.NET Core runtime", High, "dep.missing", s(r"(?i)(500\.31\b|Failed to load ASP\.NET Core runtime|framework 'Microsoft\.(AspNetCore|NETCore)\.App', version '[^']+' (\(x\d+\) )?was not found)"), 1,
            "The .NET runtime version the application targets is not installed on the server.", "The server has an older/newer .NET runtime than the app's target framework.",
            ["Run dotnet --list-runtimes on the server.", "Install the matching '.NET Hosting Bundle' (for IIS) or runtime from dotnet.microsoft.com, then iisreset.", "Or publish the app self-contained."]),
        e!("iis.500_21", "IIS / ASP.NET Core", "HTTP 500.21 / 500.19 (AspNetCoreModuleV2)", "ASP.NET Core Module not installed", High, "dep.missing", s(r#"(?i)(500\.21\b|Handler "aspNetCore" has a bad module "AspNetCoreModuleV2"|AspNetCoreModuleV2.{0,40}(bad module|not recognized))"#), 1,
            "IIS does not know the ASP.NET Core Module: the .NET Hosting Bundle is not installed (or was installed before IIS).", "Hosting Bundle missing or installed before the IIS role.",
            ["Install the .NET Hosting Bundle (repair it if IIS was added later).", "Run iisreset (or restart the server)."]),
        e!("iis.502_5", "IIS / ASP.NET Core", "HTTP 502.5", "ANCM out-of-process startup failure", High, "process.crash", s(r"(?i)(502\.5\b|ANCM Out-Of-Process Startup Failure|Process Failure)"), 2,
            "The ASP.NET Core process (dotnet.exe) failed to start or crashed when IIS tried to launch it.", "Wrong processPath/arguments in web.config, missing runtime, or a startup exception.",
            ["Enable stdout logging (see 500.30) and check the Application event log.", "Run the exact processPath/arguments from web.config in a console on the server."]),
        e!("iis.500_19", "IIS / ASP.NET Core", "HTTP 500.19", "Configuration data is invalid", High, "config.invalid", s(r"(?i)(500\.19\b|The requested page cannot be accessed because the related configuration data for the page is invalid)"), 2,
            "IIS cannot read the configuration for the site. The error page shows an error code: 0x8007000d = malformed web.config or missing module; 0x80070021 = locked section; 0x80070005 = app-pool identity cannot read web.config.",
            "Malformed web.config, a module referenced by the config that is not installed, a locked section, or file permissions.",
            ["Read the 'Error Code' on the 500.19 page and handle it (LogMind explains these codes).", "Validate web.config (add it to the analysis).", "Grant IIS_IUSRS read access to the site folder."]),
        e!("iis.503", "IIS / ASP.NET Core", "HTTP 503", "Service unavailable (application pool stopped)", High, "service.failed", s(r"(?i)(HTTP Error 503\. The service is unavailable|application pool .{0,60} (is being automatically disabled|has been disabled))"), 2,
            "The site's application pool is stopped. IIS disables a pool automatically after 5 crashes within 5 minutes (Rapid-Fail Protection).", "The worker process crashes repeatedly, or the pool identity's password expired.",
            ["Open IIS Manager > Application Pools and start the pool; note if it stops again.", "Look in the System log for WAS events 5002/5021 and in the Application log for crashes (1000/1026).", "Fix the crash; update the identity password if it expired."]),
        e!("iis.403_14", "IIS / ASP.NET Core", "HTTP 403.14", "Directory listing denied", Medium, "", s(r"(?i)(403\.14\b|The Web server is configured to not list the contents of this directory)"), 2,
            "IIS found no default document and no handler for the request, so it tried to list the folder.", "The application was not deployed, its handler is not configured, or the ASP.NET Core module is missing.",
            ["Verify the site's physical path contains the published app (web.config present).", "Install the Hosting Bundle for ASP.NET Core apps, or ASP.NET for classic apps."]),

        // ───────────── SQL Server ─────────────
        e!("sql.18456", "SQL Server", "Error 18456", "Login failed", High, "auth.failed", s(r"(?i)(Login failed for user|Error: 18456)"), 2,
            "SQL Server rejected the login. The server's error log contains a 'State' that says why: 2/5 user unknown, 6 Windows login used with SQL authentication, 7 login disabled, 8 wrong password, 11/12 valid login without server access, 18 password must be changed, 38/40 database not found or not accessible, 58 server allows Windows authentication only.",
            "Wrong credentials, a disabled login, SQL authentication not enabled (mixed mode off), or the default database is missing.",
            ["Find the 'State' in the SQL Server error log (SSMS > Management > SQL Server Logs).", "State 58: enable 'SQL Server and Windows Authentication mode' and restart the service.", "State 38/40: fix the database name in the connection string or the login's default database.", "State 8: reset the password; check for stray spaces in the connection string."]),
        e!("sql.instance_not_found", "SQL Server", "Error 26 / 40", "Server or instance not found", High, "db.connection_refused", s(r"(?i)(A network-related or instance-specific error occurred while establishing a connection to SQL Server|Error Locating Server/Instance Specified|error: 26\b|error: 40\b - Could not open a connection to SQL Server)"), 1,
            "The client could not reach the SQL Server instance.", "Wrong server\\instance name, SQL Server service stopped, TCP/IP disabled in SQL Server Configuration Manager, firewall blocking TCP 1433 / UDP 1434, or SQL Server Browser stopped for named instances.",
            ["Check the server name and instance (e.g. .\\SQLEXPRESS — in JSON written .\\\\SQLEXPRESS).", "Start the 'SQL Server (INSTANCE)' and, for named instances, 'SQL Server Browser' services.", "Enable TCP/IP in SQL Server Configuration Manager and restart the service.", "Open TCP 1433 (and UDP 1434 for named instances) in the server's firewall; test with Test-NetConnection server -Port 1433."]),
        e!("sql.cert_untrusted", "SQL Server", "", "Certificate chain not trusted (Encrypt=True default)", High, "tls.failure", s(r"(?i)(The certificate chain was issued by an authority that is not trusted)"), 1,
            "The client requires an encrypted connection and does not trust the SQL Server certificate. Since Microsoft.Data.SqlClient 4.0 (EF Core 7+), Encrypt=True is the default, so existing connection strings start failing after an upgrade.",
            "SQL Server uses a self-signed certificate that the client does not trust.",
            ["Preferred: install a certificate from a trusted CA on SQL Server.", "For development only: add TrustServerCertificate=True to the connection string.", "Or set Encrypt=False if encryption is not required on that network."]),
        e!("sql.cannot_open_db", "SQL Server", "Error 4060", "Cannot open database", High, "config.missing", s(r"(?i)(Cannot open database .{0,80} requested by the login)"), 2,
            "The login succeeded but the database in the connection string does not exist or the login has no access to it.", "Wrong database name, database not created/restored yet, or missing user mapping.",
            ["Check the Database / Initial Catalog value.", "Create the database (run migrations) or map the login to it with a user."]),
        e!("sql.log_full", "SQL Server", "Error 9002", "Transaction log full", Critical, "disk.full", s(r"(?i)(The transaction log for database .{0,80} is full)"), 1,
            "The database's transaction log is full; all writes fail.", "Full recovery model without log backups, a long-running transaction, or the log disk is full.",
            ["Check log_reuse_wait_desc in sys.databases.", "Take a log backup (full recovery) or switch to simple recovery if point-in-time restore is not needed.", "Free disk space on the log drive."]),
        e!("sql.deadlock_1205", "SQL Server", "Error 1205", "Deadlock victim", Medium, "db.deadlock", s(r"(?i)(was deadlocked on .{0,40} resources with another process and has been chosen as the deadlock victim)"), 2,
            "Two transactions blocked each other and SQL Server aborted one.", "Inconsistent access order, missing indexes causing scans, long transactions.",
            ["Capture the deadlock graph (system_health Extended Events session).", "Access tables in a consistent order, add indexes, keep transactions short, and retry the victim."]),

        // ───────────── Frequent Windows runtime messages ─────────────
        e!("ps.execution_policy", "PowerShell", "", "Running scripts is disabled (execution policy)", Medium, "", s(r"(?i)(cannot be loaded because running scripts is disabled on this system|is not digitally signed\. You cannot run this script)"), 1,
            "PowerShell's execution policy prevents the script from running. It is a safety setting, not a security boundary.",
            "The default policy is Restricted on Windows clients; downloaded scripts are also marked as coming from the internet.",
            ["For your own account: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned", "For a downloaded script you trust: Unblock-File .\\script.ps1", "For a single run: powershell -ExecutionPolicy Bypass -File .\\script.ps1"]),
        e!("ps.not_recognized", "PowerShell / cmd", "", "Command not recognised", Medium, "dep.missing", s(r"(?i)(is not recognized as the name of a cmdlet, function, script file, or operable program|is not recognized as an internal or external command)"), 1,
            "Windows could not find the command: it is not installed, not on PATH, or (PowerShell) a script in the current folder was called without .\\ in front.",
            "Program not installed, PATH not updated (a terminal opened before installation keeps the old PATH), or a missing module.",
            ["Check the program is installed: where.exe name (cmd) / Get-Command name (PowerShell).", "Open a new terminal after installing so PATH is reloaded.", "To run a script from the current folder in PowerShell use .\\script.ps1."]),
        e!("py.unicode_encode_console", "Python on Windows", "", "UnicodeEncodeError on the Windows console", Medium, "", s(r"(?i)UnicodeEncodeError: '(charmap|cp\d+)' codec can't encode character"), 1,
            "Python could not print/write a character (Persian, Arabic, emoji…) because the output uses a legacy Windows code page (cp1252, cp437, cp1256) instead of UTF-8.",
            "Output redirected to a file or pipe, an old console, or open() without encoding on Windows.",
            ["Set PYTHONUTF8=1 (or PYTHONIOENCODING=utf-8) for the process, or run python -X utf8.", "Open files with open(path, 'w', encoding='utf-8').", "In the console, chcp 65001 switches to UTF-8."]),
        e!("py.unicode_decode_cp", "Python on Windows", "", "UnicodeDecodeError with a Windows code page", Medium, "", s(r"(?i)UnicodeDecodeError: '(charmap|cp\d+|gbk)' codec can't decode byte"), 1,
            "Python read a UTF-8 file using the Windows default code page (cp1252/cp1256…). On Windows, open() without encoding= does not use UTF-8.",
            "open() / read_csv() called without encoding='utf-8'.",
            ["Pass encoding='utf-8' (or 'utf-8-sig' for files with a BOM) to open()/read_csv().", "Or enable UTF-8 mode globally with PYTHONUTF8=1."]),
        e!("py.msvc_required", "Python on Windows", "", "Microsoft Visual C++ 14.0 or greater is required", Medium, "dep.missing", s(r"(?i)Microsoft Visual C\+\+ 14\.0 or greater is required"), 1,
            "pip tried to compile a package from source and no C++ compiler is installed.", "No pre-built wheel exists for this Python version/architecture.",
            ["Prefer a Python version for which the package publishes wheels (check PyPI 'Download files').", "Or install 'Build Tools for Visual Studio' with the 'Desktop development with C++' workload."]),
        e!("py.store_alias", "Python on Windows", "", "Python was not found (Microsoft Store alias)", Medium, "dep.missing", s(r"(?i)Python was not found; run without arguments to install from the Microsoft Store"), 1,
            "The 'python' command resolved to the Windows App Execution Alias, not to an installed Python.", "Python not installed or not on PATH; the Store alias takes precedence.",
            ["Install Python from python.org with 'Add python.exe to PATH', or use the py launcher.", "Settings > Apps > Advanced app settings > App execution aliases: turn off python.exe/python3.exe."]),
        e!("win.path_too_long", "Windows", "", "Path too long (MAX_PATH 260)", Medium, "fs.not_found", s(r"(?i)(The specified path, file name, or both are too long|PathTooLongException|Filename too long)"), 1,
            "A path exceeded the classic Windows 260-character limit (MAX_PATH).", "Deep node_modules or build output folders, long user names or a project inside a deeply nested folder.",
            ["Enable long paths: set HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem\\LongPathsEnabled = 1 (or the Group Policy 'Enable Win32 long paths'); applications must also be long-path aware.", "For Git: git config --system core.longpaths true", "Move the project closer to the drive root (e.g. C:\\src\\proj)."]),
        e!("node.eperm_rename", "Node.js on Windows", "", "EPERM: operation not permitted (file locked)", Medium, "fs.locked", s(r"(?i)EPERM: operation not permitted, (rename|unlink|rmdir|open)"), 1,
            "Node could not rename/delete a file because Windows has it open in another process.", "Antivirus scanning, the search indexer, an editor or a running dev server holding files in node_modules or the build folder.",
            ["Stop running dev servers/watchers and retry.", "Exclude the project folder from real-time antivirus scanning.", "Delete node_modules and reinstall if it is left half-updated."]),
        e!("git.ssl_local_issuer", "Git on Windows", "", "SSL certificate problem: unable to get local issuer certificate", High, "tls.failure", s(r"(?i)SSL certificate problem: (unable to get local issuer certificate|self[- ]signed certificate in certificate chain)"), 1,
            "Git (OpenSSL backend) does not trust the certificate presented — typically a corporate proxy or antivirus HTTPS inspection.", "Interception certificate trusted by Windows but not by Git's own CA bundle.",
            ["Make Git use the Windows certificate store: git config --global http.sslBackend schannel", "Never disable verification (http.sslVerify=false) permanently."]),
    ]
});

/// All entries matching `text`, best (most specific) first, de-duplicated by id.
pub fn find(text: &str) -> Vec<&'static WinEntry> {
    if text.len() > 200_000 {
        return vec![];
    }
    let mut v: Vec<&WinEntry> = ENTRIES.iter().filter(|e| e.re.is_match(text)).collect();
    v.sort_by_key(|e| (e.priority, std::cmp::Reverse(e.severity)));
    v
}

/// Quick check used by the log engine to decide whether an unlevelled line is an event.
pub fn any(text: &str) -> bool {
    ENTRIES.iter().any(|e| e.re.is_match(text))
}

pub fn get(id: &str) -> Option<&'static WinEntry> {
    ENTRIES.iter().find(|e| e.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(t: &str) -> Vec<&'static str> {
        find(t).iter().map(|e| e.id).collect()
    }
    #[test]
    fn exception_codes_in_all_forms() {
        assert_eq!(
            ids("Exception code: 0xc0000005")[0],
            "ntstatus.access_violation"
        );
        assert_eq!(
            ids("Process exited with code -1073741819.")[0],
            "ntstatus.access_violation"
        );
        assert_eq!(ids("exit code 3221225477")[0], "ntstatus.access_violation");
        assert_eq!(
            ids("Exception code: c0000409")[0],
            "ntstatus.stack_buffer_overrun"
        );
        assert!(
            ids("value 0x0000000a in register").is_empty(),
            "short bug check numbers need context"
        );
        assert_eq!(
            ids("The bugcheck was: 0x0000000a (0x0, 0x2, 0x0, 0xfffff80)")[0],
            "bugcheck.irql"
        );
        assert!(ids("Stop code: DPC_WATCHDOG_VIOLATION").contains(&"bugcheck.dpc_watchdog"));
        assert_eq!(
            ids("Error 0x80070005: Access is denied.")[0],
            "hresult.access_denied"
        );
    }
    #[test]
    fn events_installer_iis_sql() {
        assert!(ids(
            "Kernel-Power 41 The system has rebooted without cleanly shutting down first."
        )
        .contains(&"event.kernel_power_41"));
        assert!(
            ids("The device, \\Device\\Harddisk0\\DR0, has a bad block.")
                .contains(&"event.disk_bad_block")
        );
        assert_eq!(
            ids("MSI (s) (A0:B4) [12:00:01:123]: Product: X -- Installation failed. Error 1603")[0],
            "msi.1603"
        );
        assert_eq!(
            ids("Action ended 12:00:00: InstallFinalize. Return value 3.")[0],
            "msi.return_value_3"
        );
        assert_eq!(
            ids("HTTP Error 500.30 - ASP.NET Core app failed to start")[0],
            "iis.500_30"
        );
        assert_eq!(
            ids("Login failed for user 'app'. Reason: ... [CLIENT: 10.0.0.5]")[0],
            "sql.18456"
        );
        assert!(
            ids("UnicodeEncodeError: 'charmap' codec can't encode character '\\u0633'")
                .contains(&"py.unicode_encode_console")
        );
        assert_eq!(find("The application-specific permission settings do not grant Local Activation permission")[0].severity, Severity::Info);
        assert!(ids("all good, port 41 open").is_empty());
    }
    #[test]
    fn every_entry_has_steps_and_valid_sig() {
        for e in ENTRIES.iter() {
            assert!(!e.steps.is_empty(), "{}", e.id);
            assert!(
                e.sig.is_empty() || crate::knowledge::get(e.sig).is_some(),
                "{} maps to unknown signature {}",
                e.id,
                e.sig
            );
        }
    }
}
