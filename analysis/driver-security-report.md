# Windows Driver Security Assessment

## Executive summary
- Driver: `./075793e4fd36666a9fabd067f923424e/DVDFAB.SYS` ("DVDFab Passkey Driver", Keepstreams Software Limited, FileVersion 8.0.3.10, OriginalFilename DVDFAB.SYS, InternalName dvdfab)
- MD5: `075793e4fd36666a9fabd067f923424e`
- SHA-256: `36182c71007bce1276e46a5fb0d73b05197d1c390a9cbd0c63007d9032615c30`
- Size: 86056 bytes
- Architecture: PE32+ AMD64, native subsystem, WDM (legacy control device plus PnP upper filter for optical drives via AddDevice)
- Signer: embedded Authenticode blob present; certificate chain contains "Microsoft Windows Hardware Compatibility Publisher" (attestation / WHQL style signing). Signature validity not verified with a trust store.
- Linker timestamp: reported as 2026-10-19 (may be forged)
- PDB: `D:\passkey\A10_80310\Source\obj_wdk\10.0.26100.0\x64\Release\dvdfab.pdb` (vendor build path embedded in the binary), GUID 495D62B112BE462494185D1E745CBA89 age 1
- Overall risk: **Critical**
- Hardware requirement: **No** for the vulnerable surface. `DriverEntry` unconditionally creates `\Device\DVDFab` and `\DosDevices\DVDFab`; the vulnerable IOCTLs are served on that control device. Only the SCSI pass-through filter path needs an attached optical drive, and it was not needed for the findings below.
- Assessment limitations: static analysis only (radare2). No INF was supplied, so a registry/INF `Security` override of the device DACL cannot be ruled out. Driver was not loaded or executed.

## Attack-surface summary
| Surface | Evidence | Reachability | Risk |
|---|---|---|---|
| `\\.\DVDFab` control device, IOCTL 0x222018 | `ZwCreateFile` with caller-chosen access mask, share mode and drive letter, no `OBJ_KERNEL_HANDLE`, no `OBJ_FORCE_ACCESS_CHECK`, handle returned to caller (0x1400062dc) | Likely low-privilege | Critical |
| IOCTL 0x22201c | unbounded `memcpy` into driver `.data` global, length = caller count * 16 (0x1400070c4) | Likely low-privilege | High |
| IOCTL 0x222010 | `ZwWriteFile` on caller-selected **kernel** handle (value OR 0xffffffff80000000), overwrites first 0x28 bytes of the file (0x14000787c) | Likely low-privilege | High |
| IOCTL 0x222004 | `ObReferenceObjectByHandle(KernelMode, no type)` on caller handle, object dereferenced while a system thread still waits on it (0x1400060e4 / 0x1400061c0) | Likely low-privilege | Medium |
| IOCTL 0x222014 | caller count drives OOB read past SystemBuffer and `ZwQueryObject` on kernel handles (0x140005d28) | Likely low-privilege | Medium |
| Default dispatch on control device (READ, WRITE, QUERY_INFORMATION, ...) | forwards to `DeviceExtension+0xC0` although the control-device extension is 4 bytes (0x140004cb0) | Likely low-privilege | Medium (DoS) |
| Filter devices: IOCTL_SCSI_PASS_THROUGH(_DIRECT) 0x4d004/0x4d014, 0x222080 | handled in 0x140004630 non-control branch | Requires optical drive stack | Not assessed in depth |

## Device and access-control analysis
### Device objects and interfaces
`DriverEntry` (0x140015000) calls 0x14000566c which:
- fills all 28 `MajorFunction` slots with 0x140004cb0, then sets CREATE/CLOSE/CLEANUP=0x1400045e0, DEVICE_CONTROL=0x140004630, INTERNAL_DEVICE_CONTROL=0x140004eb0, POWER=0x140004e70, PNP=0x140004cd0, `DriverUnload`=0x1400077e0, `AddDevice`=0x140003940.
- `IoCreateDevice(DriverObject, ExtSize=4, L"\\Device\\DVDFab", FILE_DEVICE_UNKNOWN (0x22), FILE_DEVICE_SECURE_OPEN (0x100), Exclusive=FALSE)` at 0x140005752.
- sets `DeviceExtension->Type = 1` (control device marker) and creates `\DosDevices\DVDFab` at 0x1400057a4.
### Security descriptors
No `IoCreateDeviceSecure`, no SDDL string, no `ObSetSecurityObjectByPointer`. The device therefore receives the I/O manager default descriptor for a named device (SYSTEM and Administrators full, Everyone read/execute). All control IOCTLs are `FILE_ANY_ACCESS`, so a handle opened with any (even zero) desired access is sufficient.
### Create/open authorization
0x1400045e0: if `DeviceExtension->Type == 1` it completes the IRP with `STATUS_SUCCESS`. No SID, privilege, process or token check.
### Reachability conclusion
`Likely low-privilege` (an INF-level DACL override is the only unverified factor).

## Dispatch map
| Major function / callback | Address | Purpose |
|---|---:|---|
| DriverEntry | 0x140015000 -> 0x14000566c | init, control device |
| AddDevice | 0x140003940 | attach filter to optical drive stacks |
| IRP_MJ_CREATE / CLOSE / CLEANUP | 0x1400045e0 | complete success on control device, pass down on filter |
| IRP_MJ_DEVICE_CONTROL | 0x140004630 | control IOCTLs (Type==1) / SCSI filter |
| IRP_MJ_INTERNAL_DEVICE_CONTROL | 0x140004eb0 | SCSI SRB filtering (kernel-only) |
| IRP_MJ_POWER | 0x140004e70 | pass-through |
| IRP_MJ_PNP | 0x140004cd0 | pass-through / removal |
| all others | 0x140004cb0 | `IofCallDriver(ext->LowerDevice @ +0xC0)` with no control-device check |
| DriverUnload | 0x1400077e0 | cleanup |

## IOCTL inventory
Control-device IOCTLs (all METHOD_BUFFERED, FILE_ANY_ACCESS, DeviceType 0x22), dispatched by subtraction chain at 0x14000469c. Full detail in `075793e4fd36666a9fabd067f923424e_evidence/ioctl-inventory.csv`.

| IOCTL | In / Out | Handler | Behavior |
|---|---|---|---|
| 0x222000 | 4 / 4 | inline | writes word 2 to output |
| 0x222004 | 8 / 0 | 0x1400060e4 | reference caller handle (KernelMode), spawn waiter thread |
| 0x222008 | 0 / 0xC | 0x140005b84 | read config globals |
| 0x22200c | 0xC / 0 | 0x140007390 | set config globals |
| 0x222010 | 0x10 / 0 | 0x14000787c | read+write 0x28 bytes at offset 0 of a kernel-handle file |
| 0x222014 | >=0xC / 4 | 0x140005d28 | scan caller list of kernel handle values with ZwQueryObject |
| 0x222018 | >=0xC / 8 | 0x1400062dc | **kernel-mode ZwCreateFile, handle returned to caller** |
| 0x22201c | 0x144 / 0 | 0x1400070c4 | copy count*16 bytes into global table |
| 0x222020 | 8 / 0 | 0x14000604c | add/remove PID in 20-entry list |

## Findings

### [CRITICAL] Kernel-mode ZwCreateFile proxy returns access-check-free file/volume handles to any caller
- **Confidence:** High (code path, controlled fields and missing flags confirmed); Medium for the symbolic-link variant (depends on OS object-manager hardening, see limitations).
- **CWE:** CWE-269, CWE-782, CWE-250
- **Affected IOCTL:** 0x222018 (DeviceType 0x22, Function 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
- **Handler:** 0x1400062dc, called from 0x140004740
- **Reachability:** `\\.\DVDFab`, likely any local user.
- **Attacker-controlled input (SystemBuffer):** `+0x0 DWORD DesiredAccess`, `+0x4 DWORD ShareAccess`, `+0x8 BYTE DriveLetter`. Size checks: InputBufferLength >= 0xC, OutputBufferLength == 8.
- **Privileged sink:** `ZwCreateFile(&h, DesiredAccess | SYNCHRONIZE, {Length 0x30, Root NULL, Name L"\\??\\<DriveLetter>:", Attributes OBJ_CASE_INSENSITIVE (0x40)}, &iosb, NULL, FILE_ATTRIBUTE_NORMAL, ShareAccess, FILE_OPEN, FILE_NON_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0)` at 0x1400063a7. The resulting handle (or -1) is written to `SystemBuffer+0` and returned to user mode (Information = 8).
- **Impact:** Because the call originates in kernel mode (PreviousMode = KernelMode) and `OBJ_FORCE_ACCESS_CHECK` is not set, neither the I/O manager nor the file system performs a DACL check; the caller obtains a handle in its own handle table with the full requested access. Without `OBJ_KERNEL_HANDLE` the handle is usable from user mode.
  - Direct: `\??\C:` opened with `GENERIC_READ` gives a standard user raw read access to the system volume (normally Administrators only). Every sector, including offline-readable copies of SAM/SYSTEM/SECURITY hive data, becomes readable: credential material disclosure and privilege escalation.
  - Variant: `\??\` resolves through the caller's own per-logon device map. A standard user can define a private drive letter (DefineDosDevice / NtCreateSymbolicLinkObject in its LUID DosDevices directory) whose target is any existing file path, e.g. a SYSTEM service binary, and receive a write handle to it, bypassing TrustedInstaller/SYSTEM ACLs: direct elevation to SYSTEM.
- **Evidence:** `0x14000631f movzx eax, byte [rcx+8]` -> drive letter; `0x140006336 mov edx, [rbx]`/`bts edx,0x14` -> DesiredAccess|SYNCHRONIZE; `0x140006374 mov eax,[rbx+4]` -> ShareAccess; `0x14000639b mov dword [..], 0x40` -> Attributes; `0x1400063bb mov [rbx], rcx` -> handle returned. Template string at 0x14000c4c0 = `\??\A:`.
- **Missing or ineffective controls:** no caller identity/privilege check; no `OBJ_KERNEL_HANDLE`; no `OBJ_FORCE_ACCESS_CHECK` / `IO_FORCE_ACCESS_CHECK`; access mask and share mode taken verbatim from the caller; no device DACL.
- **Limitations:** Raw volume writes to filesystem-owned sectors of a mounted volume are blocked by the file system unless the volume is locked, so the direct volume path is primarily a read primitive. The symbolic-link variant relies on the object manager following a user-created link for a kernel-mode open; this holds for medium-integrity callers but is blocked for links created from sandboxed (low IL / AppContainer) tokens. Not dynamically confirmed.
- **Remediation:** remove the IOCTL or restrict the device with `IoCreateDeviceSecure` (SYSTEM/service SID only); pass `OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK` (or use `IoCreateFileEx` with `IO_FORCE_ACCESS_CHECK`); never accept a caller access mask; never return kernel-opened handles to user mode.

#### Call chain
```text
CreateFile("\\.\DVDFab")  -> 0x1400045e0 (no checks)
DeviceIoControl(0x222018, in>=0xC, out==8)
  -> 0x140004630  ext->Type==1, sub chain at 0x14000469c
  -> 0x140004721  InputLen>=0xC, OutputLen==8
  -> 0x1400062dc  name="\??\"+buf[8]+":", access=buf[0]|SYNCHRONIZE, share=buf[4]
  -> ZwCreateFile (KernelMode, no force-access-check, user-mode handle)
  -> *(HANDLE*)SystemBuffer = h  -> returned to caller
```

#### Reconstructed logic
```c
NTSTATUS Ioctl_222018(struct { ULONG Access; ULONG Share; UCHAR Letter; } *b) {
    WCHAR path[] = L"\\??\\A:"; path[4] = b->Letter;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL); // no KERNEL_HANDLE / FORCE_ACCESS_CHECK
    st = ZwCreateFile(&h, b->Access | SYNCHRONIZE, &oa, &iosb, NULL, 0x80, b->Share, FILE_OPEN, 0x60, NULL, 0);
    *(HANDLE*)b = NT_SUCCESS(st) ? h : (HANDLE)-1;
}
```

### [HIGH] Unbounded copy into driver global table (kernel .data overflow)
- **Confidence:** High
- **CWE:** CWE-787, CWE-125, CWE-190
- **Affected IOCTL:** 0x22201c (InputBufferLength must equal 0x144, OutputBufferLength 0)
- **Handler:** 0x1400070c4
- **Attacker-controlled input:** `+0x0 DWORD Count`; `+0x4 ...` entries.
- **Privileged sink:** `memcpy(0x140013144, SystemBuffer+4, (Count << 4) & 0xFFFFFFFF)` at 0x1400070e7; Count also stored to global 0x140013140.
- **Impact:** the destination table holds 20 x 16 bytes (0x140 bytes, ending at 0x140013284) and the source buffer is 0x144 bytes. Any Count > 20 reads beyond the pool SystemBuffer (adjacent pool data, partially groomable) and writes past the table into the driver's mutex at 0x1400132a0, PID table at 0x1400132e0, config bytes at 0x140013380..0x14001338b, and with large counts past the end of `.data` (0x140014000) into read-only `.pdata` -> bugcheck. Reliable local DoS; corruption of a KMUTEX and driver state with semi-controlled data. Turning this into code execution was not demonstrated.
- **Missing controls:** no `Count <= 20` check; 32-bit shift overflow.
- **Remediation:** validate `Count <= 20` and `4 + Count*16 <= InputBufferLength`.

### [HIGH] Caller-selected kernel handle file corruption
- **Confidence:** Medium-High
- **CWE:** CWE-782, CWE-284
- **Affected IOCTL:** 0x222010 (In == 0x10, Out == 0)
- **Handler:** 0x14000787c
- **Attacker-controlled input:** `+0x0 QWORD handle` (forced to kernel handle by `or r14, 0xffffffff80000000`), `+0x8/+0x9` bytes merged into the written data.
- **Privileged sink:** `ZwReadFile` then `ZwWriteFile(h, ..., buf, 0x28, &ByteOffset=0)` where buf = 2 x InterruptTime + 32 bytes of `RtlRandom` output.
- **Impact:** any local user can overwrite the first 0x28 bytes of any file object reachable through a System-process (kernel) handle, for example registry hive files held open by the kernel, causing data destruction and unbootable systems. Content is not attacker controlled, so no elevation is claimed.
- **Remediation:** never accept handle values from user mode for kernel-handle operations; remove the IOCTL.

### [MEDIUM] KernelMode handle reference with no type and premature dereference (UAF / DoS)
- **Confidence:** Medium
- **CWE:** CWE-416, CWE-843
- **Affected IOCTL:** 0x222004 (In == 8)
- **Handler:** 0x1400060e4, thread 0x1400061c0
- **Detail:** `ObReferenceObjectByHandle(buf[0], 0, NULL /*any type*/, KernelMode, &obj)` accepts user or kernel handles of any type. A system thread is started with `obj` as context and waits on it (`KeWaitForSingleObject(obj)`), but the dispatcher calls `ObfDereferenceObject(obj)` immediately after thread creation (0x1400061af). Closing the user handle can free the object while the thread waits on it (use-after-free); passing a non-dispatcher object (e.g. a kernel file handle) leads to an invalid wait. When the wait completes the thread clears `ext+0x648` on every filter device with magic 0xBC614E.
- **Remediation:** use `UserMode`, require `*ExEventObjectType`, keep the reference until the thread exits.

### [MEDIUM] Out-of-bounds read of SystemBuffer and kernel handle probing
- **Confidence:** High
- **CWE:** CWE-125
- **Affected IOCTL:** 0x222014 (In >= 0xC, Out == 4)
- **Handler:** 0x140005d28
- **Detail:** loop `for i < buf[1]` reads `buf[2+i]` with no relation to InputBufferLength, ORs each with 0xffffffff80000000 and calls `ZwQueryObject(ObjectNameInformation)` on that kernel handle; returns the first handle whose decoded name matches a hard-coded suffix. Large counts read beyond the pool allocation (bugcheck); the oracle leaks kernel handle-table information.
- **Remediation:** bound the count by the buffer length; drop the kernel-handle probing from the user interface.

### [MEDIUM] Default dispatch on control device forwards to an invalid lower device (DoS)
- **Confidence:** Medium
- **CWE:** CWE-476 / CWE-823
- **Handler:** 0x140004cb0 (all majors except CREATE/CLOSE/CLEANUP/DEVICE_CONTROL/INTERNAL/POWER/PNP)
- **Detail:** unconditionally calls `IofCallDriver(*(DEVICE_OBJECT**)(DeviceExtension+0xC0), Irp)`; the control device's extension is only 4 bytes, so +0xC0 is outside the extension. `ReadFile` / `GetFileInformationByHandle` on `\\.\DVDFab` from any user likely bugchecks.
- **Remediation:** check `ext->Type == 1` and complete with `STATUS_INVALID_DEVICE_REQUEST`.

## Non-findings and effective mitigations
- 0x222000, 0x222008, 0x22200c, 0x222020: fixed-size reads/writes of driver configuration globals and a 20-entry PID list; bounded, no privileged sink.
- SCSI pass-through path (filter devices only, 0x4d014 at 0x1400049eb..0x140004a7c): `IoAllocateMdl` on the caller-supplied `DataBuffer` pointer followed by `MmProbeAndLockPages(mdl, KernelMode (edx=0), IoModifyAccess)` and `MmMapLockedPagesSpecifyCache`. Probing a user-supplied pointer with `KernelMode` would allow kernel addresses; this is a potential arbitrary kernel read/write, but it is only reachable through a handle to an optical drive stack where this filter is attached, i.e. it requires specific hardware and was not assessed further. Flagged as an unresolved hardware-dependent risk.
- `ZwOpenProcess`/`ZwDuplicateObject`/`ObOpenObjectByPointer` (0x140004174, 0x14000aa00) are internal helpers not reachable with caller-controlled PIDs from the control-device IOCTLs.

## Unresolved questions
- Whether the vendor installer sets a restrictive device DACL through the INF or registry `Security` value.
- Exact OS behavior for kernel-mode opens through per-user DosDevices links on the newest Windows builds.
- Exploitability of the .data overflow beyond DoS.

## Remediation priorities
1. Remove IOCTL 0x222018 or add `OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK` and a fixed access mask.
2. Create the control device with `IoCreateDeviceSecure` restricted to SYSTEM / the service SID.
3. Bound `Count` in 0x22201c and 0x222014.
4. Stop accepting kernel handle values from user mode (0x222010, 0x222014, 0x222004).
5. Guard the default dispatch for the control device.

## Appendix A: IOCTL decoding
| IOCTL | DeviceType | Function | Method | Access |
|---|---|---|---|---|
| 0x222000 | 0x22 | 0x800 | BUFFERED | ANY |
| 0x222004 | 0x22 | 0x801 | BUFFERED | ANY |
| 0x222008 | 0x22 | 0x802 | BUFFERED | ANY |
| 0x22200c | 0x22 | 0x803 | BUFFERED | ANY |
| 0x222010 | 0x22 | 0x804 | BUFFERED | ANY |
| 0x222014 | 0x22 | 0x805 | BUFFERED | ANY |
| 0x222018 | 0x22 | 0x806 | BUFFERED | ANY |
| 0x22201c | 0x22 | 0x807 | BUFFERED | ANY |
| 0x222020 | 0x22 | 0x808 | BUFFERED | ANY |
| 0x222080 | 0x22 | 0x820 | BUFFERED | ANY (filter devices only) |
| 0x4d004 / 0x4d014 | 0x4 (CONTROLLER) | 0x401 / 0x405 | BUFFERED | R/W (filter devices only) |

## Appendix B: Key functions
See `075793e4fd36666a9fabd067f923424e_evidence/key-functions.md`.

## Appendix C: Evidence commands
See `075793e4fd36666a9fabd067f923424e_evidence/commands.txt`.

## Proof of concept
`075793e4fd36666a9fabd067f923424e_poc/createfile_poc.c` demonstrates the Critical finding (IOCTL 0x222018). It was written but never compiled or executed during this assessment.
