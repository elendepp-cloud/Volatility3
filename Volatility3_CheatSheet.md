# Volatility 3 — Memory Forensics Cheat Sheet

> Practical reference for Windows memory analysis, process enumeration, malware detection, kernel investigation, and forensic artifact extraction.

---

## 1. Installation & Setup

### Clone Volatility 3

```bash
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3
```

### Check available options

```bash
python3 vol.py -h
```

### Check Volatility version

```bash
python3 vol.py --version
```

### List available plugins

```bash
python3 vol.py --help | less
```

### Set memory dump path

To avoid typing the full path every time:

```bash
export DUMP=~/Desktop/Investigations/Investigation-1.vmem
```

Example command:

```bash
python3 vol.py -f "$DUMP" windows.info
```

**Important:** Plugin availability and command-line options can differ between Volatility versions. Check the plugin's help when necessary.

```bash
python3 vol.py windows.malfind -h
```

---

# 2. Basic Memory Information

### windows.info

Displays information about the operating system and memory image.

```bash
python3 vol.py -f "$DUMP" windows.info
```

Useful information:
- Operating system version
- Windows build number
- System time
- Architecture
- Kernel information

**Investigation purpose:** Identify the operating system and establish the environment before further analysis.

---

# 3. Process Enumeration

Process enumeration helps identify running applications, suspicious processes, and potential malware.

### windows.pslist

Lists active processes using the Windows process linked list.

```bash
python3 vol.py -f "$DUMP" windows.pslist
```

Useful for:
- Identifying running processes
- Finding process IDs (PID)
- Finding parent process IDs (PPID)
- Checking process start times

### windows.psscan

Scans memory for process structures.

```bash
python3 vol.py -f "$DUMP" windows.psscan
```

Useful for:
- Finding hidden processes
- Detecting terminated processes
- Identifying processes potentially unlinked by rootkits

**Important:** `psscan` may find terminated processes and false positives. A process appearing in `psscan` does not automatically mean it is malicious.

### windows.pstree

Displays processes in a hierarchical tree.

```bash
python3 vol.py -f "$DUMP" windows.pstree
```

Useful for:
- Identifying parent-child relationships
- Detecting suspicious process spawning
- Understanding process execution chains

Example:

```text
explorer.exe
 └── reader_sl.exe
```

### windows.cmdline

Displays command-line arguments used to start processes.

```bash
python3 vol.py -f "$DUMP" windows.cmdline
```

Useful for:
- Finding suspicious commands
- Identifying scripts and executable arguments
- Investigating PowerShell execution

### windows.envars

Displays process environment variables.

```bash
python3 vol.py -f "$DUMP" windows.envars
```

Useful for:
- Investigating environment configuration
- Identifying suspicious paths
- Finding potentially exposed environment variables

### windows.getsids

Displays security identifiers (SIDs) associated with processes.

```bash
python3 vol.py -f "$DUMP" windows.getsids
```

Useful for:
- Identifying process security contexts
- Investigating user privileges
- Understanding which account owns a process

---

# 4. Process Comparison

A useful investigation technique is comparing `pslist` and `psscan`.

```bash
python3 vol.py -f "$DUMP" windows.pslist
python3 vol.py -f "$DUMP" windows.psscan
```

| Plugin | Purpose |
|---|---|
| pslist | Lists processes through linked lists |
| psscan | Scans memory for process structures |
| pstree | Shows process hierarchy |

**Investigation tip:**

If a process appears in `psscan` but not in `pslist`, investigate it further. It could be terminated, hidden, or an artifact requiring validation.

---

# 5. Handles, Files, Registry & Threads

### windows.handles

Lists object handles associated with processes.

```bash
python3 vol.py -f "$DUMP" windows.handles
```

Filter by PID:

```bash
python3 vol.py -f "$DUMP" windows.handles --pid 1640
```

Useful for:
- Investigating open handles
- Finding suspicious objects
- Identifying registry keys
- Investigating synchronization objects

Examples of object types:
- File
- Key
- Process
- Thread
- Event
- Mutant

### windows.filescan

Scans memory for file objects.

```bash
python3 vol.py -f "$DUMP" windows.filescan
```

Useful for:
- Finding file artifacts
- Identifying potentially deleted files
- Investigating suspicious file paths

### windows.dumpfiles

Extracts cached file contents from memory.

```bash
python3 vol.py -f "$DUMP" windows.dumpfiles --help
```

Example:

```bash
python3 vol.py -f "$DUMP" -o extracted_files windows.dumpfiles
```

Filter by PID when supported:

```bash
python3 vol.py -f "$DUMP" -o extracted_files windows.dumpfiles --pid 1640
```

**Investigation purpose:** Extract available file artifacts for further analysis.

---

# 6. Registry Analysis

The Windows Registry contains configuration, user activity, persistence information, and system settings.

### windows.registry.hivelist

Lists Registry hives found in memory.

```bash
python3 vol.py -f "$DUMP" windows.registry.hivelist
```

### windows.registry.printkey

Displays Registry key information.

```bash
python3 vol.py -f "$DUMP" windows.registry.printkey
```

Example: investigate a Registry path.

```bash
python3 vol.py -f "$DUMP" windows.registry.printkey --key "Microsoft\Windows\CurrentVersion\Run"
```

Useful Registry locations:

```text
Software\Microsoft\Windows\CurrentVersion\Run
Software\Microsoft\Windows\CurrentVersion\RunOnce
ControlSet001\Services
```

**Investigation purpose:**
- Identify suspicious persistence mechanisms
- Investigate installed applications
- Examine system configuration

---

# 7. Network Connection Enumeration

Network analysis helps identify suspicious connections and potential command-and-control (C2) communication.

### windows.netstat

Displays network connections and sockets.

```bash
python3 vol.py -f "$DUMP" windows.netstat
```

Useful for:
- Investigating established connections
- Identifying remote IP addresses
- Finding suspicious network activity

### windows.netscan

Scans memory for network objects.

```bash
python3 vol.py -f "$DUMP" windows.netscan
```

Useful for:
- Finding TCP connections
- Identifying UDP endpoints
- Detecting network artifacts that may not appear in active connection lists

**Important:** A connection found in memory is not automatically malicious. Investigate the process, remote address, port, and connection state.

---

# 8. DLL Enumeration

DLL analysis helps identify libraries loaded by processes.

### windows.dlllist

Lists DLLs loaded by processes.

```bash
python3 vol.py -f "$DUMP" windows.dlllist
```

Filter by PID:

```bash
python3 vol.py -f "$DUMP" windows.dlllist --pid 1640
```

Useful for:
- Identifying loaded libraries
- Finding suspicious DLLs
- Investigating DLL injection
- Identifying DLLs loaded from unusual directories

**Investigation tip:**

Pay attention to DLLs loaded from:
- Temporary directories
- User profile directories
- Downloads folders
- Unusual application directories

A DLL outside `System32` is not automatically malicious.

---

# 9. Malware Analysis & Code Injection

### windows.malfind

Identifies potentially suspicious memory regions associated with injected code.

```bash
python3 vol.py -f "$DUMP" windows.malfind
```

Filter by PID:

```bash
python3 vol.py -f "$DUMP" windows.malfind --pid 1640
```

Useful for:
- Detecting suspicious memory regions
- Investigating possible code injection
- Finding executable memory allocations
- Identifying possible fileless malware

Important memory permissions:

| Permission | Meaning |
|---|---|
| R | Read |
| W | Write |
| X | Execute |

Examples:

```text
PAGE_READWRITE
PAGE_EXECUTE_READ
PAGE_EXECUTE_READWRITE
```

`PAGE_EXECUTE_READWRITE` can be suspicious because memory can be written to and executed.

### MZ Header

The hexadecimal signature:

```text
4d 5a
```

Represents the `MZ` header commonly found at the beginning of Windows executable files.

Useful indicators:
- MZ header
- Executable memory permissions
- Unusual memory regions
- Memory without a corresponding mapped file

**Important:** These indicators require further investigation. They are not proof of malware by themselves.

### windows.vadinfo

Displays information about Virtual Address Descriptors (VADs).

```bash
python3 vol.py -f "$DUMP" windows.vadinfo
```

Filter by PID:

```bash
python3 vol.py -f "$DUMP" windows.vadinfo --pid 1640
```

Useful for:
- Investigating virtual memory regions
- Examining memory permissions
- Finding suspicious allocations
- Investigating possible injected code

### windows.memmap

Displays the memory map of a process.

```bash
python3 vol.py -f "$DUMP" windows.memmap --pid 1640
```

Dump process memory:

```bash
python3 vol.py -f "$DUMP" -o dumped_memory windows.memmap --pid 1640 --dump
```

Useful for:
- Extracting process memory
- Investigating suspicious memory regions
- Further malware analysis

---

# 10. Kernel Analysis

Kernel-level analysis helps identify rootkits, malicious drivers, and system-level manipulation.

### windows.ssdt

Displays the System Service Descriptor Table.

```bash
python3 vol.py -f "$DUMP" windows.ssdt
```

**SSDT — System Service Descriptor Table**

The SSDT contains references to Windows system service routines.

Rootkits may attempt to modify SSDT entries to redirect legitimate system calls.

Investigate:
- Unexpected function addresses
- Unusual module associations
- Suspicious kernel memory locations

### windows.modules

Lists loaded kernel modules and drivers.

```bash
python3 vol.py -f "$DUMP" windows.modules
```

Useful for:
- Identifying loaded drivers
- Investigating kernel modules
- Finding unusual module paths

### windows.driverscan

Scans memory for driver objects.

```bash
python3 vol.py -f "$DUMP" windows.driverscan
```

Useful for:
- Finding potentially hidden drivers
- Investigating unlinked DRIVER_OBJECT structures
- Detecting suspicious kernel components

### windows.modscan

Scans memory for kernel modules.

```bash
python3 vol.py -f "$DUMP" windows.modscan
```

Useful for:
- Finding modules potentially hidden from standard module lists
- Investigating rootkit activity

### windows.moddump

Extracts kernel modules from memory.

```bash
python3 vol.py -f "$DUMP" -o dumped_modules windows.moddump
```

Useful for:
- Extracting suspicious drivers
- Performing static analysis
- Investigating kernel-level malware

---

# 11. Advanced Driver Investigation

### windows.callbacks

Examines registered kernel callbacks.

```bash
python3 vol.py -f "$DUMP" windows.callbacks
```

Useful for investigating:
- Process creation callbacks
- Thread creation callbacks
- Image loading callbacks
- Suspicious callback addresses

### windows.driverirp

Examines driver I/O Request Packet (IRP) dispatch routines.

```bash
python3 vol.py -f "$DUMP" windows.driverirp
```

Useful for:
- Investigating driver dispatch tables
- Finding suspicious function pointers
- Examining potential kernel manipulation

---

# 12. YARA Scanning

YARA allows analysts to search memory for patterns associated with malware.

### windows.yarascan

Search memory using YARA rules.

```bash
python3 vol.py -f "$DUMP" windows.yarascan --help
```

Example rule:

```yara
rule Suspicious_MZ_Header
{
    strings:
        $mz = "MZ"

    condition:
        $mz at 0
}
```

Save the rule:

```bash
nano mz_rule.yar
```

Run YARA scan:

```bash
python3 vol.py -f "$DUMP" windows.yarascan --yara-file mz_rule.yar
```

Filter by PID if supported:

```bash
python3 vol.py -f "$DUMP" windows.yarascan --pid 1640 --yara-file mz_rule.yar
```

**Investigation purpose:**
- Search for known malware patterns
- Identify suspicious strings
- Detect specific byte sequences
- Support malware hunting

---

# 13. Useful Investigation Commands

### Search output for a specific process

```bash
python3 vol.py -f "$DUMP" windows.pslist | grep -i "explorer"
```

### Search for a PID

```bash
python3 vol.py -f "$DUMP" windows.handles | grep "1640"
```

### Search for suspicious memory permissions

```bash
python3 vol.py -f "$DUMP" windows.malfind | grep -i "EXECUTE"
```

### Search for MZ headers

```bash
python3 vol.py -f "$DUMP" windows.malfind | grep -i "MZ"
```

### Save command output

```bash
python3 vol.py -f "$DUMP" windows.pslist > pslist.txt
```

### Save multiple investigation results

```bash
mkdir -p results

python3 vol.py -f "$DUMP" windows.info > results/info.txt
python3 vol.py -f "$DUMP" windows.pslist > results/pslist.txt
python3 vol.py -f "$DUMP" windows.psscan > results/psscan.txt
python3 vol.py -f "$DUMP" windows.pstree > results/pstree.txt
python3 vol.py -f "$DUMP" windows.netscan > results/netscan.txt
python3 vol.py -f "$DUMP" windows.malfind > results/malfind.txt
python3 vol.py -f "$DUMP" windows.dlllist > results/dlllist.txt
```

---

# 14. Recommended Memory Investigation Workflow

A practical order for investigating a suspicious Windows memory image:

| Step | Plugin | Objective |
|---|---|---|
| 1 | windows.info | Identify operating system |
| 2 | windows.pslist | Enumerate active processes |
| 3 | windows.psscan | Search for hidden or terminated processes |
| 4 | windows.pstree | Investigate process hierarchy |
| 5 | windows.cmdline | Examine process arguments |
| 6 | windows.getsids | Investigate process identities |
| 7 | windows.handles | Examine process handles |
| 8 | windows.dlllist | Investigate loaded DLLs |
| 9 | windows.netscan | Investigate network activity |
| 10 | windows.malfind | Search for suspicious memory regions |
| 11 | windows.vadinfo | Investigate virtual memory |
| 12 | windows.modules | Examine kernel modules |
| 13 | windows.driverscan | Search for suspicious drivers |
| 14 | windows.ssdt | Investigate possible SSDT hooks |
| 15 | windows.filescan | Search for file artifacts |
| 16 | windows.registry.hivelist | Identify Registry hives |

---

# 15. Important Concepts

| Concept | Explanation |
|---|---|
| PID | Process Identifier |
| PPID | Parent Process Identifier |
| DLL | Dynamic Link Library |
| VAD | Virtual Address Descriptor |
| SSDT | System Service Descriptor Table |
| IRP | I/O Request Packet |
| C2 | Command and Control |
| Rootkit | Malware designed to hide its presence |
| Code Injection | Executing code inside another process |
| Fileless Malware | Malware operating without relying primarily on a traditional executable file on disk |
| MZ Header | Common signature of Windows executable files |
| YARA | Pattern-matching tool for malware identification |

---

# 16. Important Notes

- A process found by `psscan` is not necessarily malicious.
- An unusual DLL path is a reason to investigate, not proof of compromise.
- `PAGE_EXECUTE_READWRITE` can indicate suspicious memory activity, but legitimate software can also use it.
- An MZ header is an indicator of a possible executable, not automatic proof of malware.
- A network connection alone does not establish malicious activity.
- Always correlate findings across multiple plugins.
- Preserve original memory evidence and document commands, timestamps, and findings.

---

# 17. Official Resources

- [Volatility 3 — GitHub](https://github.com/volatilityfoundation/volatility3)
- [Volatility Documentation](https://volatility3.readthedocs.io/)
- [YARA Documentation](https://yara.readthedocs.io/)

**Core principle:** Memory forensics is about correlating artifacts. One suspicious result is a lead; multiple independent findings can build a stronger case.
