# Installed pymobiledevice3 read interfaces

Source-only inspection on 2026-12-10. Package root:
`C:/Users/Color_Fox/AppData/Roaming/Python/Python314/site-packages/pymobiledevice3`.
No device connection, package installation or new capture was performed here.
The connected iPad's reported build is **21G93**; the existing reverse-engineered
kernel is **21G101**. Keep each observation's build and boot-session identity.

## Direct result

The installed ordinary lockdown services expose no arbitrary device `sysctl`
reader and no method for downloading the native `boot_args` structure, a full
physical RAM range table, or the binary runtime Apple DeviceTree. The shortest
existing route is to read an already completed sysdiagnose/stackshot/panic.
An already available DVT/RSD service offers an additional stackshot route for
the **boot command-line string** and kernel image UUID records. These fields
are distinct from the native `boot_args` structure and its physical addresses.

## Existing crash/sysdiagnose files: reuse the current lockdown object

```python
from pymobiledevice3.services.crash_reports import CrashReportsManager

# `lockdown` is the parent's existing, paired service provider.
async with CrashReportsManager(lockdown) as reports:
    entries = await reports.ls('/DiagnosticLogs/sysdiagnose', depth=1)
    # Select an existing completed .tar.gz returned above.
    await reports.pull(local_directory, entry=selected_remote_path, erase=False)
    # For a selected existing .ips/.panic report:
    raw = await reports.afc.get_file_contents(selected_report_path)
```

`services/crash_reports.py:226` implements `ls`; `:309` implements `pull` with
`erase=False` by default. The manager's context entry does not invoke the crash
mover. Avoid calling `get_new_sysdiagnose` to retrieve an already completed
archive: it waits for a recent `IN_PROGRESS_` file, then for notification
`com.apple.sysdiagnose.sysdiagnoseStopped` (`:390..471`). Its Python API defaults
to **erase=True**, so a future use must explicitly pass `erase=False`.

There is no sysdiagnose-trigger API implemented in this service. Installed CLI
`cli/crash.py:360..367` explicitly says it only waits/downloads and asks for a
brief Power+VolUp+VolDown gesture. No new device action is needed for existing
archives. This source review does not establish another remote trigger.

For existing `.ips`/panic data, the installed companion package
`pycrashreport/crash_report.py:1576..1590` reads exact lines
`Fileset Kernelcache UUID` and `Kernel UUID`. Preserve both UUID roles and the
report's build/boot session. An old report identifies its recorded boot, not
automatically the current one.

## Offline archive triage

First list members without extracting the entire archive:

```python
import re, tarfile

with tarfile.open(local_archive, 'r:gz') as archive:
    candidates = [m for m in archive if m.isfile() and re.search(
        r'(sysctl|ioreg|devicetree|device.tree|boot.?arg|stackshot|panic|'
        r'system.?version|system.?info|spindump)', m.name, re.I)]
    for member in candidates:
        print(member.name, member.size)
```

The patterns above select candidates; this package does not define the member
filenames or guarantee their presence. Read the selected text/JSON/plist and
look for these concrete fields:

| Need | Read if present | Meaning |
| --- | --- | --- |
| Boot command line | `kern.bootargs`, `boot-args`, stackshot `boot_args` | NUL/string content, not native BootArgs structure |
| RAM capacity | explicit `hw.memsize` | Byte count; keep the original key/unit |
| RAM layout | DT memory node `reg`, `/chosen/memory-map` properties, explicit physical range dump | Preserve raw bytes, cell sizes and address/size interpretation; capacity alone supplies no PA ranges |
| Kernel identity | `Kernel UUID`, `Fileset Kernelcache UUID`, stackshot kernel image load records | Keep kernel and fileset UUID distinct |
| Mapper policy | actual AppleARMPE property dictionary and boot command line | Preserve absent/present plus capture shape/build; no conversion from `iommu-present` is established |

The installed parser also handles Jetsam `memoryStatus.pageSize/memoryPages`
(`pycrashreport/crash_report.py:1288..1294`); it does not label their sum as
`hw.memsize` or expose physical RAM layout.

## DVT, only if its service is already available under the task constraints

`services/dvt/instruments/dvt_provider.py:18..34` states that iOS17 uses the RSD
service `com.apple.instruments.dtservicehub`. Plain lockdown pairing alone is
not a demonstrated available DVT transport. Do not enable Developer Mode,
reboot, mount a developer image or perform extra pairing for these examples.

```python
from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
from pymobiledevice3.services.dvt.instruments.device_info import DeviceInfo
from pymobiledevice3.services.dvt.instruments.core_profile_session_tap import CoreProfileSessionTap

async with DvtProvider(already_available_rsd) as dvt:
    async with DeviceInfo(dvt) as info:
        hardware = await info.hardware_information()
        system = await info.system_information()
    async with CoreProfileSessionTap(dvt, {}, sample_callstacks=False) as tap:
        shot = await tap.get_stackshot(timeout=10)
```

The dictionary keys returned by `hardwareInformation`/`systemInformation` are
not specified locally (`device_info.py:34..38,135..155`); save their raw response
before deciding whether a native memory byte count is present.
`mach_kernel_name()` returns a name, not a UUID (`:171..179`).

The CoreProfile tap configures/starts/stops a temporary tracing session
(`core_profile_session_tap.py:916..926`). Its parser explicitly supports:

- KCDATA type `0x90e` → `boot_args`, parsed as a C string (`:105,206,557`).
- Type `0x91c` → `kernelcache_load_info`, containing `imageLoadAddress` and
  `imageUUID` (`:119,214,316..318,566`).
- Type `0x90f` → `osversion`; absence of any record remains absence.

The same class's static `CoreProfileSessionTap.parse_stackshot(raw)` can parse
an existing raw KCDATA stackshot completely offline (`:1085..1094`). The local
CLI is `python -m pymobiledevice3 developer dvt core-profile-session stackshot
--out snapshot.json`; supplying `--out` returns before symbol-server lookup
(`cli/developer/dvt/core_profile_session.py:649..651`).

## Existing log relay and registry API limits

`services/os_trace.py:337` provides `OsTraceService(lockdown).syslog(pid=0)`.
Returned records have `image_uuid`, `image_name`, `image_offset` and
`process_image_uuid` (`:117..125,139..152`). A kernel sender UUID can be recorded
when a matching record is actually returned; retain the sender name instead
of treating every image UUID as a kernel/fileset UUID. `create_archive(out,
size_limit=..., age_limit=..., start_time=...)` reads stored logs as a PAX tar
stream (`:242..291`), without requiring a sysdiagnose. Logs contain only values
that were logged; the service offers no arbitrary sysctl or memory read.

`DiagnosticsService.ioregistry` sends only `Request`, `CurrentPlane`,
`EntryName`, `EntryClass` and returns the server's `Diagnostics.IORegistry`
unchanged (`services/diagnostics.py:1114..1152`). There is no client-side
property stripping and no implemented full-properties/DT-binary flag.
`mobilegestalt` explicitly handles the iOS17.4+ deprecated response
(`:1037..1052`). `FileRelayService` only requests named diagnostic source
bundles and has no BootArgs/sysctl/DT-specific operation
(`services/file_relay.py:47..84`).

## Directed receiver implemented locally

`research/device_snapshot/sysdiagnose.py` implements the read-only AFC receiver.
Its first device invocation was `--list`: one paired USB iPad16,3 / J717AP /
t8132 / 17.6.1 / **21G93**, `/DiagnosticLogs/sysdiagnose` missing, zero archive
handles opened. Existing panic reports were not read by this receiver.

Prepare a fresh output directory name and start the waiting process before
requesting a manual gesture:

```powershell
C:\Python314\python.exe research/device_snapshot/sysdiagnose.py --wait-seconds 900 --output (Join-Path 'C:\Users\Color_Fox\apple-research-generated\20261210\runs' ('device-sysdiagnose-'+(Get-Date -Format yyyyMMddTHHmmss)))
```

The receiver keeps its AFC connection alive, polls at five-second intervals,
and prints ongoing waiting/streaming JSON including the actual read-only AFC
file handle once an archive is opened. It accepts a completed `.tar.gz` only
after its size/mtime stay unchanged over two observations. `--list` never opens
archive files. No trigger, mover, deletion or restart API is called.

Only `source.json` and `excerpts.json` are saved. Source members and line numbers
are retained for selected values. Boot command-line tokens are limited to a
small allowlist of numeric research options and flags; omitted tokens are
counted. The output explicitly distinguishes a boot command line, a DT BootArgs
address/size descriptor, and the unavailable native `boot_args` structure.

Compressed AFC reads are at most 64KiB per request and 512MiB total. Expanded
input is capped at 1GiB, regular members at 20000, selected text members at 64,
each text member at 8MiB, each line at 16KiB, and excerpts at 128. Extension
headers are separately bounded before tarfile processes their data. Unsafe
paths, links and sparse files are rejected; `extractall` is never used. At least
one compressed source byte is left unread, so complete archive integrity is
not claimed. A bounded stop preserves selected fields already obtained.
The stream stops early once capacity, boot command line, kernel UUID and a
memory-node `reg` have all been found, even if later members remain unread.

Offline verification is `python research/device_snapshot/sysdiagnose.py
--self-test`: four memory streams cover field filtering/redaction, original
member/line provenance, traversal/link rejection, compressed/expanded bounds,
the 64KiB AFC bridge and tar extension bounds. No output archive/member files
are written by the test.
