"""Check the normal media write rejection against saved 21G93 projections."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import apfs_nx_biodone_reference_check as biodone_reference
from apfs_nx_recycle_reference_check import Snapshot

HERE = Path(__file__).resolve().parent
LIVE = HERE.parents[3] / "sptm-boot-region-transition-live"
KERNEL = (HERE.parents[2] / "recovered-artifacts" /
          "firmware/build-21G93/kernel/kernelcache.release.ipad16.payload")
B = 0xfffffe0000000000
ACCESS, INITIALIZED, CALLBACK, COMPLETE, RETURN, RELEASED, LOG, LOGGED, BIODONE = (
    B + offset for offset in (0xa158fec, 0xa159c10, 0xa160138, 0x8661ae4,
                              0xa160208, 0xa160230, 0x85ed788, 0xa16029c, 0x81837a4)
)
MINOR_TABLE = B + 0xadf6068
BUF_BYTES = 0x150
MEDIA_FRAME_BYTES = 0x40
ERRNO_TEXT_ADDRESS = B + 0x85fefa0
ERRNO_TEXT_BYTES = 0x1e8
PHASES = ("callback", "complete", "release", "log", "residual", "translate",
          "error", "error_flag", "biodone")
U64 = C.c_uint64
Header = C.c_uint8 * BUF_BYTES
ErrnoText = C.c_uint8 * ERRNO_TEXT_BYTES


class Input(C.Structure):
    _fields_ = [(name, U64) for name in ("buffer", "action", "parameter", "descriptor",
                                        "minor_media", "minor_name", "errno_text_address")]
    _fields_ += [("access", C.c_uint32)]


class Event(C.Structure):
    _fields_ = [("phase", U64), ("args", U64 * 5)]


class ErrnoLookup(C.Structure):
    _fields_ = [(name, U64) for name in ("index", "address", "width", "word", "target")]


class Output(C.Structure):
    _fields_ = [("count", U64), ("events", Event * len(PHASES)),
                ("log_format", C.c_char_p), ("log_reason", C.c_char_p),
                ("header", Header), ("translation", ErrnoLookup)]


def read_errno_text(path):
    sys.path.insert(0, str(HERE.parent / "recovery"))
    from rebind_21g93 import KC

    kernel = KC(path)
    raw = bytearray()
    for address in range(ERRNO_TEXT_ADDRESS, ERRNO_TEXT_ADDRESS + ERRNO_TEXT_BYTES, 4):
        word, section = kernel.word(address)
        assert word and section["member"] == "com.apple.kernel"
        assert section["segment"] == "__TEXT_EXEC" and section["section"] == "__text"
        raw.extend(word)
    return ErrnoText.from_buffer_copy(raw)


def stage(folder, label, actor, pc):
    snap = Snapshot(folder / f"{label}-{actor}.json.gz")
    assert snap.case["entry"] == pc, (snap.case["entry"], pc)
    return snap


def receipts(folder, label, actor, end):
    rows = []
    for path in sorted((folder / label).glob(f"slice-*/{actor}.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            rows.append(json.load(stream))
    assert rows and rows[-1]["stop"] == end and not rows[-1]["strict"], (label, actor)
    return rows


def accesses(rows):
    return [(kind, pc, address, size, int.from_bytes(bytes.fromhex(raw), "little"))
            for row in rows for kind, pc, address, size, raw in row["accesses"]]


def call_order(rows, anchors):
    trace = [pc for row in rows for pc in row["trace"]]
    after = 0
    for offset in anchors:
        after = trace.index(B + offset, after) + 1


def observed_string(rows, address, text):
    expected = text + b"\0"
    observed = {}
    for row in rows:
        for action, _, start, _, raw in row["accesses"]:
            if action == "r":
                for offset, byte in enumerate(bytes.fromhex(raw), start - address):
                    if 0 <= offset < len(expected):
                        assert observed.setdefault(offset, byte) == byte
    assert bytes(observed[i] for i in range(len(expected))) == expected


def model(lib, errno_text, media, actor):
    source = stage(media, "access", actor, ACCESS)
    x = source.case["registers"]
    completion, descriptor, media_object = x[19], x[21], x[22]
    buffer, action, parameter = (source.uint(completion + offset) for offset in (0, 8, 16))
    assert source.uint(buffer + 0xc0) == descriptor
    assert source.uint(descriptor + 0x88, 4) == 1

    # Derive the BSD callback's active minor from the original b_dev.
    minors = source.uint(MINOR_TABLE)
    index = source.uint(buffer + 0x64, 4) & 0xffffff
    assert index < source.uint(minors + 8, 4)
    bucket = source.uint(source.uint(minors) + (index >> 6) * 8)
    minor = bucket + (index & 63) * 0x50
    assert source.uint(minor, 1) & 1 and source.uint(minor + 0x10) == media_object

    # The independent IOMedia initializer supplies the access value.
    initialized = stage(media, "initialized", actor, INITIALIZED)
    access_address = media_object + 0xb0
    access = initialized.uint(access_address, 4)
    init_rows = receipts(media, "initialized", actor, INITIALIZED)
    assert ("w", INITIALIZED - 4, access_address, 4, access) in accesses(init_rows)

    config = Input(buffer, action, parameter, descriptor, media_object, source.uint(minor + 0x18),
                   ERRNO_TEXT_ADDRESS, access)
    header = Header.from_buffer_copy(source.read(buffer, BUF_BYTES))
    result = Output()
    assert lib.apfs_nx_media_result_reference(C.byref(config), header, errno_text,
                                               C.byref(result)) == 0
    return source, config, result, minor


def handoff(lib, root, logged_path, source, result, data, payload, sample, actor):
    # The independent complete, release and IOLog services have returned.
    # Their saved state precedes the three error-completion stores.
    runtime = biodone_reference.Snapshot(logged_path)
    assert runtime.case["entry"] == LOGGED
    final_event = result.events[result.count - 1]
    assert final_event.phase == len(PHASES)
    buffer = final_event.args[0]
    assert runtime.read(buffer, BUF_BYTES) == source.read(buffer, BUF_BYTES)
    assert runtime.read(data, len(payload)) == payload

    # Install the media C output and the preserved input payload. The media
    # tail call unwinds to the caller's stack and passes the buf in x0.
    runtime.memory.update(enumerate(bytes(result.header), buffer))
    runtime.memory.update(enumerate(payload, data))
    runtime.case = dict(entry=BIODONE, registers=[buffer],
                        sp=source.case["sp"] + MEDIA_FRAME_BYTES,
                        architecture=runtime.case["architecture"])
    follow = biodone_reference.replay_snapshot(lib, runtime, root / "apfs-nx-biodone",
                                               sample, actor)
    follow.update(runtime_input=str(logged_path), input_header_bytes=BUF_BYTES,
                  input_payload_bytes=len(payload))
    return follow


def check(lib, errno_text, root, sample, actor, with_biodone):
    media = root / "apfs-nx-media-write" / sample
    cleanup = root / "apfs-nx-iopl-complete" / sample
    release = root / "apfs-nx-descriptor-release" / sample
    source, config, result, minor = model(lib, errno_text, media, actor)
    data = source.uint(config.descriptor + 0x78)
    length = source.uint(config.descriptor + 0x50)
    payload = source.read(data, length)
    if with_biodone:
        # Build the downstream input before opening the native result frame.
        follow = handoff(lib, root, release / f"logged-{actor}.json.gz",
                         source, result, data, payload, sample, actor)

    rejected = stage(media, "rejected", actor, CALLBACK)
    complete = stage(media, "cleanup", actor, COMPLETE)
    returned = stage(cleanup, "returned", actor, RETURN)
    released = stage(release, "release", actor, RELEASED)
    log = stage(release, "log", actor, LOG)
    logged = stage(release, "logged", actor, LOGGED)
    biodone = stage(release, "result", actor, BIODONE)

    rejected_rows = receipts(media, "rejected", actor, CALLBACK)
    complete_rows = receipts(media, "cleanup", actor, COMPLETE)
    release_rows = receipts(release, "release", actor, RELEASED)
    log_rows = receipts(release, "log", actor, LOG)
    logged_rows = receipts(release, "logged", actor, LOGGED)
    result_rows = receipts(release, "result", actor, BIODONE)
    translation = result.translation
    if actor == "target":
        errno_case = translation.target - B
        call_order(rejected_rows + complete_rows + release_rows + log_rows + logged_rows + result_rows,
                   (0xa162fd8, 0xa160138, 0xa160204, 0xa160208, 0xa16022c, 0xa160278,
                    0xa160298, 0x85ed788, 0xa16029c, 0xa1602f0, 0xa160328, 0x85fefc4,
                    errno_case, errno_case + 4, errno_case + 8, 0xa16033c, 0xa16036c))

    cb = rejected.case["registers"]
    retained = [cb[0], cb[2], cb[3]]
    for snap in (complete, returned, released, log, logged):
        assert snap.case["registers"][19:22] == retained
    assert complete.case["registers"][30] == RETURN
    assert returned.case["registers"][0] == 0
    assert biodone.case["registers"][30] == rejected.case["registers"][30]
    rejected_reads = accesses(rejected_rows)
    assert ("r", ACCESS, config.minor_media + 0xb0, 4, config.access) in rejected_reads

    returned_descriptor = returned.case["registers"][23]
    release_reads = accesses(release_rows)
    assert release_reads[0][:4] == ("r", RETURN, returned_descriptor, 8)
    log_sp = log.case["sp"]
    assert log.case["registers"][30] == LOGGED and logged.case["sp"] == log_sp
    log_format, log_reason = log.case["registers"][0], log.uint(log_sp + 8)
    observed_string(logged_rows, log_format, result.log_format)
    observed_string(logged_rows, log_reason, result.log_reason)
    log_media = next(value for kind, pc, address, _, value in accesses(log_rows)
                     if (kind, pc, address) == ("r", B + 0xa160248, minor + 0x10))

    ops = accesses(result_rows)
    buffer = config.buffer
    read_size, residual, *later = [
        (kind, pc, address, size, value) for kind, pc, address, size, value in ops
        if buffer <= address < buffer + BUF_BYTES
    ]
    error, read_flags, error_flag = later
    assert [entry[:2] for entry in (read_size, residual, error, read_flags, error_flag)] == [
        ("r", B + 0x8181d44), ("w", B + 0x8181d80), ("w", B + 0x8181cb0),
        ("r", B + 0x8181cb4), ("w", B + 0x8181cbc)
    ]
    assert all(entry[3] == 4 for entry in (read_size, residual, error, read_flags, error_flag))
    translation_media = next(entry for entry in ops
                             if entry[:4] == ("r", B + 0xa1602f8, minor + 0x10, 8))
    translation_table = next(entry for entry in ops if entry[:2] == ("r", B + 0x85fefc4))
    assert translation_table[2:] == (translation.address, translation.width, translation.word)
    assert (ops.index(residual) < ops.index(translation_media) < ops.index(translation_table)
            < ops.index(error) < ops.index(read_flags) < ops.index(error_flag))

    expected = (
        (rejected.case["entry"], *cb[:4]),
        tuple(complete.case["registers"][:2]),
        (returned_descriptor,),
        (log_media, log.uint(log_sp), log.case["registers"][20]),
        (residual[2], residual[4], read_size[2], read_size[4]),
        (translation_media[4], logged.case["registers"][20], error[4]),
        (error[2], error[4]),
        (error_flag[2], error_flag[4]),
        (biodone.case["registers"][0],),
    )
    assert result.count == len(expected)
    events = {}
    for index, (name, event, want) in enumerate(zip(PHASES, result.events, expected), start=1):
        assert event.phase == index and tuple(event.args[:len(want)]) == want, (name, want)
        events[name] = tuple(event.args[:len(want)])

    original_header = source.read(buffer, BUF_BYTES)
    for snap in (rejected, complete, returned, released, log, logged):
        assert snap.read(buffer, BUF_BYTES) == original_header
    writes = []
    for name in ("residual", "error", "error_flag"):
        address, value = events[name][:2]
        writes.append({"offset": hex(address - buffer), "value": value})
    assert biodone.read(buffer, BUF_BYTES) == bytes(result.header)
    assert biodone.case["registers"][1] == events["error"][1]
    assert payload == biodone.read(data, length)

    report = dict(input=str(media / f"access-{actor}.json.gz"),
                  callback_action=hex(events["callback"][0]),
                  callback_status=hex(events["callback"][3]), transferred=events["callback"][4],
                  complete_direction=events["complete"][1], log_format=result.log_format.decode(),
                  log_reason=result.log_reason.decode(), buffer_size=events["residual"][3],
                  residual=events["residual"][1], errno=events["error"][1],
                  errno_lookup=dict(index=translation.index, address=hex(translation.address),
                                    width=translation.width, word=hex(translation.word),
                                    target=hex(translation.target)),
                  flags=hex(events["error_flag"][1]), order=list(events), writes=writes,
                  compared_header_bytes=7 * BUF_BYTES, payload_bytes=length)
    if with_biodone:
        report["biodone"] = follow
    return report


def run(args):
    reports = {}
    errno_text = read_errno_text(args.kernel)
    with TemporaryDirectory(prefix="apfs-media-result-reference-") as tmp:
        library = Path(tmp) / "reference.so"
        sources = [str(HERE / "apfs_nx_media_result_reference.c")]
        if args.with_biodone:
            sources.append(str(HERE / "apfs_nx_biodone_reference.c"))
        subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-shared", "-fPIC", *sources,
                        "-o", str(library)], check=True)
        lib = C.CDLL(str(library))
        lib.apfs_nx_media_result_reference.argtypes = [
            C.POINTER(Input), C.POINTER(C.c_uint8), C.POINTER(C.c_uint8), C.POINTER(Output)
        ]
        if args.with_biodone:
            biodone_reference.bind(lib)
        for sample in ("vm", "8g"):
            reports[sample] = {actor: check(lib, errno_text, args.input, sample, actor,
                                            args.with_biodone)
                               for actor in ("target", "C")}
            report = reports[sample]["target"]
            metrics = [report["callback_status"], report["transferred"], report["residual"],
                       report["errno"]]
            if args.with_biodone:
                follow = report["biodone"]
                metrics += [follow["removed_block"], follow["source_window_blocks"][1]]
            print(sample, *metrics, flush=True)
    status = ("PASS_APFS_NX_MEDIA_BIODONE_HANDOFF" if args.with_biodone
              else "PASS_APFS_NX_MEDIA_RESULT_REFERENCE")
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "compact.json").write_text(json.dumps(dict(
            status=status, reports=reports, original_words_reexecuted=0,
            errno_kernel=str(args.kernel),
            boundaries=["IOMedia is active with zero access", "active nonraw BSD minor",
                        "normal complete and release return", "IOLog call arguments"],
            stop="second APFS window entry" if args.with_biodone else "entry to buf_biodone",
        ), indent=2) + "\n", encoding="utf-8")
    print(status, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=LIVE)
    parser.add_argument("--kernel", type=Path, default=KERNEL)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--with-biodone", action="store_true",
                        help="pass the modeled completion to the buf_biodone reference")
    run(parser.parse_args())
