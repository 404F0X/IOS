# Bounded kernel history sample

`kernel_log.py` uses exactly one `OsTraceService.syslog(pid=0)` stream on the
already paired USB iPad16,3/J717AP/t8132,17.6.1(21G93). The selected flags are
`PAYLOAD|HISTORICAL|NO_SENSITIVE|INFO` (`0x18c`). The receiver stops at25 seconds,
5000 records or128 retained fragments, whichever occurs first. No full log,
archive, process list, arbitrary command line, image name or filename is saved.

The source whitelist is bound to actual XNU10063.141.1 text:

- `osfmk/arm/arm_init.c:477–478`: numeric `maxmem` boot option and its MiB unit.
- `osfmk/arm/model_dep.c:470`: the `Boot args: %s` format. Extraction retains an
  empty line or only numeric `maxmem`/`zsize` tokens; all other text is discarded.
- `osfmk/arm/model_dep.c`: `Memory ID`, a platform identifier rather than size.
- `osfmk/arm/pmap/pmap_data.c:3615`: the exact `pmap_compute_io_rgns` I/O-overlap
  diagnostic. Its numbers describe the invalid I/O range.
- `osfmk/vm/vm_resident.c:760/1219/1532/1605`: actual delayed-page/bootstrap
  accounting messages. Their page counts/thresholds remain in their own roles.
- `osfmk/kern/zalloc.c:10318`: numeric `zsize` option, a zone size rather than
  installed physical RAM.

The inspected ARM initialization source consumes `/chosen/dram-base` and
`/chosen/dram-size` but does not print their values through a matching format.
Unverified strings such as `gPhysBase=...` are rejected rather than treated as
source-bound output. Historical delivery may omit the boot period entirely.

Retained matches contain only a fixed-format snippet, whitelisted numerical
fields, source role, sender-image UUID/offset, package-decoded calendar time
and raw mach timestamp. Calendar time follows the package's host-local decode;
no fabricated tick conversion is applied. Nonmatching records affect only
sampling counters. Service exception messages are discarded; only their type
may be retained.

`Q/device-kernel-log-21G93/self-test.json` records14 passing synthetic checks for
numeric extraction, metadata, PID rejection, arbitrary-text exclusion, numeric
boot-option filtering, overflow rejection and receive/save/time limits.
`capture.json` records the single actual bounded attempt and its result. An
existing capture file prevents a silent retry after interruption.

Actual result: one25.016-second receive attempt delivered371 PID0 records,
zero whitelist matches and zero saved message fragments. Status is
`NO_NEW_BOOT_INPUT`; no physical-memory or BootArgs input was recovered.

Commands (run the receive command once):

```text
python -B research/device_snapshot/kernel_log.py --artifact-root P --output Q/device-kernel-log-21G93 --self-test
python -B research/device_snapshot/kernel_log.py --artifact-root P --output Q/device-kernel-log-21G93 --seconds 25
```
