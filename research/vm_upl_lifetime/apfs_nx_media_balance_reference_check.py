"""Check the one-client IOMedia open/close effects against original scalar code."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import (Uc, UC_ARCH_ARM64, UC_HOOK_MEM_WRITE, UC_MODE_ARM,
                     UC_PROT_EXEC, UC_PROT_READ)
from unicorn import arm64_const as R

from apfs_nx_media_open_reference_check import B, KERNELS, LIVE, check as check_access
from apfs_nx_recycle_reference_check import Snapshot

HERE = Path(__file__).resolve().parent
STATES = ("pending", "completed", "rejected", "not_started")
ACTIONS = {
    1: ("lookup_provider", 0), 2: ("provider_open", 2), 3: ("provider_close", 1),
    4: ("set_open_property", 1), 5: ("number_access", 2), 6: ("add_client", 1),
    7: ("remove_client", 1), 8: ("store_media_level", 1), 9: ("release_number", 0),
    10: ("schedule_register", 1),
}
CALLS = {
    "open_get_provider": (0xa15845c, "blraa"), "provider_open": (0xa1584a8, "blraa"),
    "set_open_true": (0xa1584e0, "blraa"), "number_access": (0xa1584ec, "bl"),
    "add_client": (0xa158520, "blraa"), "release_number": (0xa15854c, "blraa"),
    "close_get_provider": (0xa158908, "blraa"), "provider_close": (0xa158984, "blraa"),
    "set_open_false": (0xa1589b8, "blraa"), "remove_client": (0xa1589ec, "blraa"),
    "schedule_register_lock": (0xa158a94, "bl"),
}
SCALARS = {
    0xa158394, 0xa158470, 0xa158494, 0xa158498, 0xa15849c, 0xa1584ac,
    0xa1584d4, 0xa1584e4, 0xa1584e8, 0xa158510, 0xa158514, 0xa158524,
    0xa1585b4, 0xa158724, 0xa1587e0, 0xa1587ec, 0xa1587f0,
    0xa1588cc, 0xa1588d0, 0xa1588d4, 0xa1588d8, 0xa15891c, 0xa158944,
    0xa158974, 0xa158978, 0xa1589ac, 0xa1589e0, 0xa1589f0, 0xa1589f4,
    0xa158a00, 0xa158a70, 0xa158a9c, 0xa158aa0,
}
SCRATCH, MEDIA_ARG, CLIENT_ARG, NUMBER_ARG = 0x10000, 0x20000, 0x30000, 0x40000


class Input(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in ("request", "aggregate", "provider_level",
        "open_provider", "open_return", "close_provider", "open_options", "close_options")]


class State(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in ("client_count", "client_level", "media_level",
                                                "open_property", "register_pending")]


class Action(C.Structure):
    _fields_ = [("kind", C.c_uint32), ("first", C.c_uint32), ("second", C.c_uint32)]


class Transition(C.Structure):
    _fields_ = [("state", State), ("status", C.c_uint32), ("count", C.c_uint32),
                ("actions", Action * 8)]


class Balance(C.Structure):
    _fields_ = [("open", Transition), ("close", Transition)]


def observation(value):
    if value is None:
        return 0
    if not isinstance(value, bool):
        raise ValueError("provider input must be None, False or True")
    return 2 if value else 1


def describe(transition):
    result = dict(status=STATES[transition.status],
                  state={name: getattr(transition.state, name) for name, _ in State._fields_},
                  actions=[])
    for action in transition.actions[:transition.count]:
        name, count = ACTIONS[action.kind]
        result["actions"].append(dict(action=name, args=[action.first, action.second][:count]))
    return result


def build(folder):
    path = Path(folder) / "media-balance.so"
    subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-shared", "-fPIC", str(HERE / "apfs_nx_media_balance_reference.c"),
                    "-o", str(path)], check=True)
    lib = C.CDLL(str(path))
    call = lib.apfs_nx_media_balance_reference
    call.argtypes = [C.POINTER(Input), C.POINTER(Balance)]
    call.restype = C.c_int
    return call


def invoke(call, candidate, *, open_provider=None, open_return=None, close_provider=None,
           open_options=0, close_options=0):
    fields = [candidate[name] for name in ("request", "aggregate", "provider_level")]
    flags = [observation(value) for value in (open_provider, open_return, close_provider)]
    if any(not isinstance(value, int) or not 0 <= value <= 0xffffffff
           for value in (*fields, open_options, close_options)):
        raise ValueError("access levels and options are uint32_t")
    config = Input(*fields, *flags, open_options, close_options)
    result = Balance()
    if call(C.byref(config), C.byref(result)):
        raise ValueError("expected a first reader-writer with an ordinary provider boundary")
    opened = describe(result.open)
    opened["return"] = {"pending": None, "completed": True, "rejected": False}[opened["status"]]
    return dict(open=opened, close=describe(result.close))


def balance(candidate, *, open_provider=None, open_return=None, close_provider=None,
            open_options=0, close_options=0):
    """Consume the access candidate. None leaves a provider boundary pending."""
    with TemporaryDirectory(prefix="apfs-media-balance-") as tmp:
        return invoke(build(tmp), candidate, open_provider=open_provider, open_return=open_return,
                      close_provider=close_provider, open_options=open_options, close_options=close_options)


def actions(step):
    return {row["action"]: row["args"] for row in step["actions"]}


def scenarios(call, candidate):
    pending = invoke(call, candidate)
    waiting = invoke(call, candidate, open_provider=True)
    denied = invoke(call, candidate, open_provider=True, open_return=False)
    complete = invoke(call, candidate, open_provider=True, open_return=True, close_provider=True)
    absent = invoke(call, candidate, open_provider=True, open_return=True, close_provider=False)
    detached = invoke(call, candidate, open_provider=False, close_provider=False)
    close_pending = invoke(call, candidate, open_provider=True, open_return=True)

    assert pending["open"]["return"] is None and list(actions(pending["open"])) == ["lookup_provider"]
    assert waiting["open"]["return"] is None and list(actions(waiting["open"])) == [
        "lookup_provider", "provider_open"]
    assert denied["open"]["return"] is False and denied["close"]["status"] == "not_started"
    assert actions(denied["open"]) == actions(waiting["open"])
    assert not any(denied["open"]["state"].values())
    assert complete["open"]["return"] is True and complete["close"]["status"] == "completed"
    assert list(actions(complete["open"])) == ["lookup_provider", "provider_open", "set_open_property",
        "number_access", "add_client", "store_media_level", "release_number"]
    assert complete["open"]["state"] == dict(client_count=1, client_level=candidate["request"],
        media_level=candidate["provider_level"], open_property=1, register_pending=0)
    assert list(actions(complete["close"])) == ["lookup_provider", "provider_close", "set_open_property",
        "remove_client", "store_media_level", "schedule_register"]
    assert complete["close"]["state"] == dict(client_count=0, client_level=0, media_level=0,
                                                open_property=0, register_pending=1)
    assert list(actions(absent["close"])) == ["lookup_provider", "remove_client",
                                             "store_media_level", "schedule_register"]
    assert absent["close"]["state"]["open_property"] == 1
    assert "provider_open" not in actions(detached["open"]) and detached["open"]["return"] is True
    assert detached["open"]["state"]["open_property"] == detached["close"]["state"]["open_property"] == 0
    assert list(actions(close_pending["close"])) == ["lookup_provider"]
    assert close_pending["close"]["state"] == close_pending["open"]["state"]
    return dict(pending=pending, waiting=waiting, denied=denied, complete=complete,
                absent_on_close=absent, detached=detached, close_pending=close_pending)


def words_for(path, KC):
    kernel = KC(path)
    words = {}
    for offset in sorted(SCALARS | {item[0] for item in CALLS.values()}):
        word, section = kernel.word(B + offset)
        assert word and section["member"] == "com.apple.iokit.IOStorageFamily"
        words[offset] = word
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for offset, mnemonic in CALLS.values():
        assert next(decoder.disasm(words[offset], B + offset)).mnemonic == mnemonic
    return words


def native_scalars(words, complete):
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(B + 0xa158000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(SCRATCH, 0x1000)
    for offset in SCALARS:
        cpu.mem_write(B + offset, words[offset])
    stores = []

    def record(uc, _kind, address, width, value, _context):
        stores.append((uc.reg_read(R.UC_ARM64_REG_PC) - B, address - SCRATCH, width, value))

    cpu.hook_add(UC_HOOK_MEM_WRITE, record)
    put, get = cpu.reg_write, cpu.reg_read

    def run(offset, count=1):
        cpu.emu_start(B + offset, B + 0xa159000, count=count)
        return get(R.UC_ARM64_REG_PC) - B

    opened, closed = actions(complete["open"]), actions(complete["close"])
    put(R.UC_ARM64_REG_X0, 0)
    assert run(0xa158470) == 0xa1584e4
    assert run(0xa1584ac) == 0xa1585b4
    put(R.UC_ARM64_REG_W26, 0)
    assert run(0xa1585b4) == 0xa158394
    run(0xa158394)
    assert get(R.UC_ARM64_REG_W24) == 0
    put(R.UC_ARM64_REG_X0, 1)
    assert run(0xa158470) == 0xa158474
    assert run(0xa1584ac) == 0xa1584b0

    open_options, level = opened["provider_open"]
    put(R.UC_ARM64_REG_X20, MEDIA_ARG)
    put(R.UC_ARM64_REG_W23, open_options)
    put(R.UC_ARM64_REG_W24, level)
    run(0xa158494, 3)
    assert [get(reg) for reg in (R.UC_ARM64_REG_X1, R.UC_ARM64_REG_X2, R.UC_ARM64_REG_X3)] == [
        MEDIA_ARG, open_options, level]
    run(0xa1584d4)
    assert get(R.UC_ARM64_REG_W2) == opened["set_open_property"][0]
    request, width = opened["number_access"]
    put(R.UC_ARM64_REG_W22, request)
    run(0xa1584e4, 2)
    assert (get(R.UC_ARM64_REG_X0), get(R.UC_ARM64_REG_W1)) == (request, width)
    put(R.UC_ARM64_REG_X21, CLIENT_ARG)
    put(R.UC_ARM64_REG_X22, NUMBER_ARG)
    run(0xa158510, 2)
    assert (get(R.UC_ARM64_REG_X1), get(R.UC_ARM64_REG_X2)) == (CLIENT_ARG, NUMBER_ARG)
    put(R.UC_ARM64_REG_X20, SCRATCH)
    run(0xa158524)

    put(R.UC_ARM64_REG_W0, complete["open"]["state"]["client_level"])
    run(0xa158724)
    assert get(R.UC_ARM64_REG_W24) == 2
    put(R.UC_ARM64_REG_X1, CLIENT_ARG)
    put(R.UC_ARM64_REG_X20, CLIENT_ARG)
    run(0xa1587e0)
    assert run(0xa1587ec, 2) == 0xa15886c
    put(R.UC_ARM64_REG_X19, SCRATCH)
    assert run(0xa1588cc, 4) == 0xa1588dc
    assert get(R.UC_ARM64_REG_W23) == closed["store_media_level"][0]
    put(R.UC_ARM64_REG_X0, 0)
    assert run(0xa15891c) == 0xa1589bc
    put(R.UC_ARM64_REG_X0, 1)
    assert run(0xa15891c) == 0xa158920
    assert run(0xa158944) == 0xa15896c
    put(R.UC_ARM64_REG_X19, MEDIA_ARG)
    put(R.UC_ARM64_REG_W22, closed["provider_close"][0])
    run(0xa158974, 2)
    assert (get(R.UC_ARM64_REG_X1), get(R.UC_ARM64_REG_X2)) == (MEDIA_ARG, closed["provider_close"][0])
    run(0xa1589ac)
    assert get(R.UC_ARM64_REG_W2) == closed["set_open_property"][0]
    run(0xa1589e0)
    assert get(R.UC_ARM64_REG_X1) == CLIENT_ARG
    put(R.UC_ARM64_REG_X19, SCRATCH)
    run(0xa1589f0)
    assert run(0xa1589f4) == 0xa1589f8
    put(R.UC_ARM64_REG_W0, 0)
    put(R.UC_ARM64_REG_X21, 0)
    assert run(0xa158a00) == 0xa158a70 and run(0xa158a70) == 0xa158a8c
    put(R.UC_ARM64_REG_X8, SCRATCH)
    run(0xa158a9c, 2)
    assert stores == [(0xa158524, 0xb0, 4, opened["store_media_level"][0]),
                      (0xa1589f0, 0xb0, 4, closed["store_media_level"][0]),
                      (0xa158aa0, 0x10, 1, closed["schedule_register"][0])]
    return dict(open_number=[request, width], open_provider_level=level,
                close_provider_level=closed["store_media_level"][0], stores=[
        dict(pc=hex(B + pc), offset=hex(offset), width=size, value=value)
        for pc, offset, size, value in stores])


def saved_closes(root):
    stop = B + 0xa15ac44
    result = {}
    for sample in ("vm", "8g"):
        result[sample] = {}
        folder = root / "apfs-nx-volume-close" / sample
        for actor in ("target", "C"):
            snap = Snapshot(folder / f"client-{actor}.json.gz")
            assert snap.case["entry"] == stop
            minor = snap.case["registers"][22]
            assert snap.uint(minor, 1) & 5 == 1 and snap.uint(minor + 0x10)
            assert snap.uint(minor + 8) == 0
            result[sample][actor] = dict(stop=hex(stop), client_slot=hex(minor + 8), client=0)
    return result


def check(candidate, root=LIVE, *, kernels=None):
    kernels = KERNELS if kernels is None else kernels
    sys.path.insert(0, str(HERE.parent / "recovery"))
    from rebind_21g93 import KC

    with TemporaryDirectory(prefix="apfs-media-balance-") as tmp:
        cases = scenarios(build(tmp), candidate)
    images = {name: words_for(path, KC) for name, path in kernels.items()}
    first = next(iter(images.values()))
    assert all(words == first for words in images.values())
    native = {name: native_scalars(words, cases["complete"]) for name, words in images.items()}
    return dict(status="PASS_APFS_NX_MEDIA_BALANCE_REFERENCE", candidate=candidate, cases=cases,
                native=native, call_sites={name: hex(B + item[0]) for name, item in CALLS.items()},
                retained_close=saved_closes(root), observed_provider_open=None,
                observed_provider_close=None, observed_client_registration=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=LIVE)
    parser.add_argument("--candidate-json", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.candidate_json:
        previous = json.loads(args.candidate_json.read_text(encoding="utf-8"))
        candidate = previous.get("candidate", previous)
    else:
        candidate = check_access(args.input, request=7)["candidate"]
    report = check(candidate, args.input)
    print(report["status"], report["cases"]["complete"]["open"]["state"],
          report["cases"]["complete"]["close"]["state"], flush=True)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "compact.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
