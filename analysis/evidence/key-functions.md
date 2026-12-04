# Key functions: DVDFAB.SYS (md5 075793e4fd36666a9fabd067f923424e)

| VA | Name (assigned) | Notes |
|---:|---|---|
| 0x140015000 | DriverEntry | calls cookie init 0x14001502c then 0x14000566c |
| 0x14000566c | InitDriver | MajorFunction table, IoCreateDevice(\Device\DVDFab, ext 4, type 0x22, SECURE_OPEN), symlink \DosDevices\DVDFab, ext->Type=1 |
| 0x140003940 | AddDevice | filter attach to optical drive stack (IoAttachDeviceToDeviceStack 0x140003a52) |
| 0x1400045e0 | DispatchCreateClose | Type==1 -> STATUS_SUCCESS, no caller checks |
| 0x140004630 | DispatchDeviceControl | Type==1: subtraction chain from 0x222000 step 4; else SCSI filter (0x4d004/0x4d014) and 0x222080 |
| 0x140004cb0 | DispatchDefault | IofCallDriver(ext+0xC0) without Type check |
| 0x1400062dc | Ioctl_OpenDriveLetter (0x222018) | ZwCreateFile("\??\X:", buf[0]|SYNCHRONIZE, attrs 0x40, share buf[4]); handle written to buf[0] |
| 0x1400070c4 | Ioctl_SetTable (0x22201c) | memcpy(0x140013144, buf+4, buf[0]<<4) unbounded |
| 0x14000787c | Ioctl_ScrambleFile (0x222010) | handle|0xffffffff80000000 -> ZwReadFile/ZwWriteFile 0x28 bytes at offset 0 |
| 0x1400060e4 | Ioctl_WatchHandle (0x222004) | ObReferenceObjectByHandle(KernelMode, any type), PsCreateSystemThread(0x1400061c0), immediate deref |
| 0x1400061c0 | WatchThread | KeWaitForSingleObject(obj), walk \Driver\dvdfab devices, clear ext+0x648 |
| 0x140005d28 | Ioctl_FindHandle (0x222014) | ZwQueryObject on buf[2+i]|0xffffffff80000000, i < buf[1] unbounded |
| 0x14000604c | Ioctl_PidList (0x222020) | 20-entry PID list add/remove |
| 0x140005b84 / 0x140007390 | Get/SetConfig (0x222008 / 0x22200c) | config bit globals |

## Pseudocode: 0x1400062dc
```c
WCHAR p[7] = L"\\??\\A:"; p[4] = (WCHAR)buf->Letter;   // buf+8
RtlInitUnicodeString(&us, p);
OBJECT_ATTRIBUTES oa = { 0x30, NULL, &us, 0x40 /*OBJ_CASE_INSENSITIVE*/, NULL, NULL };
st = ZwCreateFile(&h, buf->Access | 0x100000, &oa, &iosb, NULL, 0x80,
                  buf->Share, 1 /*FILE_OPEN*/, 0x60, NULL, 0);
*(HANDLE *)buf = NT_SUCCESS(st) ? h : (HANDLE)-1;     // Irp->IoStatus.Information = 8
```
