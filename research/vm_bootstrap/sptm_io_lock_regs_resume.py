"""Resume the independent C recipient at its saved first-DT call (72924).

The existing source-tree reference contains a deep-copied copy-stage snapshot
before its DT continuation.  Reuse that recipient, publish the changed raw
tree through the independent publication producer, and run only DT C again.
No earlier source, CPU-entry, MMU, full438, or copy instructions are executed.
"""
from __future__ import annotations

import ast
import copy
import inspect
from pathlib import Path
from types import SimpleNamespace

import sptm_entry_slot_copy_check as physical
import sptm_main_source_regions_check as regions
from vnode_reference_check import U, load, save


def _dt_continuation(case, out):
    """Extract the existing DT closure without calling its prefix wrapper."""
    module = physical.dt
    tree = ast.parse(inspect.getsource(module.reference))
    wrapper, = tree.body
    closures = [node for node in wrapper.body
                if isinstance(node, ast.FunctionDef) and node.name == "run"]
    run, = closures
    # All globals remain the original DT module's globals.  These four values
    # are exactly its enclosing function's inputs used by run(ctx).
    namespace = dict(vars(module), c=case, dlib=module.dt.build(out / "dt"),
                     copy_source=True, continuation=None)
    unit = ast.Module(body=[run], type_ignores=[])
    exec(compile(unit, inspect.getsourcefile(module.reference), "exec"), namespace)
    return namespace["run"]


def _restore(case, saved, copy_stage):
    """Restore only this C snapshot's RAM, CPU registers, roots, and keys."""
    frame = copy_stage["result"]
    entry = physical.fixups.base(case) + 0x72924
    assert frame["status"] == 4 and frame["pc"] == frame["stop"] == entry
    assert frame["pending"]["target"] == entry
    assert not copy_stage["errors"] and not copy_stage["target_RAM_or_Frame_imported"]
    assert len(frame["x"]) == 31 and len(frame["q"]) == 64
    assert 0 <= frame["nzcv"] <= 15

    architecture = copy.deepcopy(saved["architecture"])
    architecture["PSTATE"] = ((architecture["PSTATE"] & ~(15 << 28))
                              | (frame["nzcv"] << 28))
    snapshot = dict(architecture=architecture,
                    standard_pauth_keys=copy.deepcopy(
                        saved["continuation"]["standard_pauth_keys"]),
                    overlays=copy.deepcopy(copy_stage["overlays"]))
    reader, domain = regions.restore_C(case, snapshot)
    try:
        cpu = domain.cpu
        fixups = physical.fixups
        for index, value in enumerate(frame["x"]):
            cpu.reg_write(fixups.rid(index), value)
        for index in range(32):
            value = frame["q"][2 * index] | (frame["q"][2 * index + 1] << 64)
            cpu.reg_write(fixups.A.UC_ARM64_REG_Q0 + index, value)
        cpu.reg_write(fixups.A.UC_ARM64_REG_SP, frame["sp"])
        cpu.reg_write(fixups.A.UC_ARM64_REG_PC, frame["pc"])
        assert cpu.reg_read(fixups.A.UC_ARM64_REG_PSTATE) == architecture["PSTATE"]
        assert [cpu.reg_read(fixups.rid(index)) for index in range(31)] == frame["x"]
        assert cpu.reg_read(fixups.A.UC_ARM64_REG_SP) == frame["sp"]
        assert not domain.pac_fetches
        return reader, domain
    except BaseException:
        reader.close()
        raise


def reference(case, prior: Path, out: Path):
    """Return the old full reference shape with a newly published DT suffix.

    prior is the io-source-tree directory; out is the new C-v1 directory.
    The saved copy-stage result supplies every input register and the exact
    recipient overlays at 72924.  Its old DT child's RAM is never restored.
    """
    prior, out = Path(prior), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    source = prior / "C-v1/reference.json.gz"
    saved = load(source)
    old_case = load(prior / "input.json.gz")
    assert case["plan"] == old_case["plan"], "saved recipient requires its own unchanged plan"
    result = copy.deepcopy(saved)
    copy_stage = result["continuation"]["continuation"]
    # Discard the old completed DT result before constructing the new one.
    del copy_stage["continuation"]
    run = _dt_continuation(case, out)
    reader, domain = _restore(case, saved, copy_stage)
    try:
        context = dict(reader=reader, domain=domain,
                       prepublication=copy.deepcopy(saved["prepublication"]))
        publication = physical.publish_tree(context, case, "independent", out)
        copy_stage["copy_source"] = copy.deepcopy(publication)
        # Preserve the exact pre-DT recipient, independently of later writes.
        copy_stage["overlays"] = copy.deepcopy(reader.state()["overlays"])
        frame = copy_stage["result"]
        pending = SimpleNamespace(**copy.deepcopy(frame["pending"]))
        bootargs_result = SimpleNamespace(**copy.deepcopy(frame))
        bootargs_result.x = (U * 31)(*frame["x"])
        bootargs_result.pending = pending
        context["bootargs_result"] = bootargs_result
        continuation = run(context)
        continuation["publication"] = dict(
            stage="republished on own saved72924 recipient before first DT", status=0)
        copy_stage["continuation"] = continuation
        save(out / "resume-receipt.json", dict(
            source=str(source), entry=frame["pc"],
            source_snapshot="continuation.continuation before its DT continuation",
            restored_overlays="own saved copy stage; old DT child excluded",
            producer=copy.deepcopy(saved["prepublication"]["producer"]),
            publication=publication,
            prior_guest_words_reexecuted=0,
            new_DT_architecture_helpers=len(continuation["architecture_events"]),
            new_DT_architecture_fetches=len(domain.pac_fetches),
            target_RAM_or_Frame_imported=False,
            GPRs_or_keys_overridden_from_another_scope=False))
        return copy.deepcopy(result)
    finally:
        reader.close()
