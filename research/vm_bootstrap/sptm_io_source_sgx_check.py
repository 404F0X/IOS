"""Run the new fixed-SGX input branch through real CPU/ANS/UAT consumers.

Only the896A8 declared input adds the original firmware SGX subtree. Every
later actor executes from its own new parent. No runtime GPU region is added.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import subprocess
import sys
import traceback

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"vm_upl_lifetime"))
from vnode_reference_check import load,save

Q=HERE.parents[3]
DEFAULT=Q/"sptm-io-source-ans-sgx"

def stages(out, *, source_root=None):
    nvme=out/"owner/nvme"
    inputs = ["--lock-regs-root", source_root] if source_root else []
    yield "owners","sptm_io_source_ans_check.py",[
        "--output",out,"--include-sgx",*inputs],out/"checks.json"
    yield "nvme","sptm_nvme_source_complete_check.py",[
        "--parent",nvme],nvme/"complete-checks.json"
    yield "uat","sptm_source_post_nvme_check.py",[
        "--parent",nvme/"dispatch"],nvme/"dispatch/next-owner/checks.json"

def run(out,through, *, source_root=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    reports=[]
    for name,script,arguments,check in stages(out, source_root=source_root):
        command=[sys.executable,"-u","-B",str(HERE/script),*map(str,arguments)]
        try:
            if not check.exists():
                with(out/(name+"-chain.log")).open("w")as log:
                    p=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
                if p.returncode:
                    print((out/(name+"-chain.log")).read_text(),flush=True)
                    raise subprocess.CalledProcessError(p.returncode,command)
            report=load(check)
            assert report["status"].startswith("PASS"),report
            if name=="owners":
                assert report["include_sgx"]and report["through"]=="nvme-entry"
                assert load(out/"cpu/tree-input.json")["include_sgx"]
                if source_root:
                    assert Path(report["source_tree"]).resolve() == (source_root / "lock-regs-tree").resolve()
                    assert Path(report["prefix"]).resolve() == (source_root / "lock-regs-relocate").resolve()
            if name=="uat":
                assert report["actual_main"]and report["inherited_ADT"]
                assert report["missing_node"]is None
                assert report["missing_property"]=="gfx-shared-region-base"
                if source_root:
                    inherited = load(out / "ranges/checks.json")["static_subtrees"]
                    assert report["static_subtrees"] == inherited
                    assert load(out / "cpu/after-stacks-adt.json")["static_subtrees"] == inherited
                    cpu = load(out / "cpu/lookup/checks.json")["inherited_lock_regs"]
                    lock = inherited["/device-tree/chosen/lock-regs"]
                    assert lock == {key: cpu[key] for key in ("offset", "bytes")}
                    assert inherited["/device-tree/arm-io/sgx"]["bytes"] == 1264
                    save(out / "inherited-static-subtrees.json", inherited)
            reports.append(dict(stage=name,check=str(check),status=report["status"]))
            print(name,report["status"],flush=True)
            if name==through:break
        except BaseException:
            save(out/"sgx-chain-failure.json",dict(stage=name,command=command,
                traceback=traceback.format_exc(),saved_targets_preserved=True))
            raise
    result=dict(status="PASS_SPTM_STATIC_SGX_SOURCE_CHAIN",through=through,reports=reports,
        raw_input="original J717AP SGX subtree",publication_boundary="896A8",
        runtime_GPU_regions_supplied=False,DT_publications_after_second_init=0,
        original_unchanged_prefix_reexecuted=0,native_boot_admission=False)
    save(out/"sgx-chain-checks.json",result)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path)
    p.add_argument("--lock-regs-root",type=Path)
    p.add_argument("--through",choices=("owners","nvme","uat"),default="uat")
    a=p.parse_args()
    out = a.output or (a.lock_regs_root / "lock-regs-io" if a.lock_regs_root else DEFAULT)
    r=run(out,a.through,source_root=a.lock_regs_root)
    print(r["status"],r["through"],flush=True)

if __name__=="__main__":main()
