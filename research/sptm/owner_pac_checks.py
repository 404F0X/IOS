"""New owner APIB/SP execution and QEMU authentication comparisons only."""
import argparse
import ast
import copy
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import subprocess
import traceback
if __package__:
    from . import adapter, owner_pac
    from .tlbi_checks import architecture_inputs
else:
    import adapter, owner_pac
    from tlbi_checks import architecture_inputs


def lab_config(algorithm='qarma5', version='base'):
    # Public synthetic experiment patterns, never target key material.
    return dict(algorithm=algorithm, version=version,
                key_lo=0x0123456789abcdef, key_hi=0xfedcba9876543210, key_name='APIB',
                va_bits=48, tbi=False, el=1, enib=True, el2_enabled=True, hcr_api=True,
                el3_present=False, scr_api=True, fpac=False, fpaccombined=False,
                bti=False, gcs=False, pauth_lr=False)


def compare_auth(root, output):
    path = root / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77/qemu-v9.2.0-pauth_helper.c'
    source = path.read_text()
    # Reuse declarations, not the old checks/build or their execution.
    old = Path(__file__).resolve().parents[1] / 'txm_pacia/oracle_check.py'
    prefix = next(ast.literal_eval(n.value) for n in ast.parse(old.read_text()).body
                  if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PREFIX' for t in n.targets))
    primitive = source[source.index('static uint64_t pac_cell_shuffle'):source.index('static uint64_t pauth_computepac_impdef')]
    original = source[source.index('static uint64_t pauth_original_ptr('):source.index('static G_NORETURN')]
    auth = source[source.index('static uint64_t pauth_auth('):source.index('static uint64_t pauth_strip(')]
    bridge = '''
enum {PauthFeat_FPAC=3,PauthFeat_FPACCOMBINED=4};
static uint64_t pauth_ptr_mask(ARMVAParameters p){(void)p;return UINT64_C(0xffff000000000000);}
static uint64_t pauth_computepac(CPUARMState *e,uint64_t d,uint64_t m,ARMPACKey k){return pauth_computepac_architected(d,m,k,e->cpu.qarma3);}
static void pauth_fail_exception(CPUARMState *e,bool d,int k,uintptr_t r){(void)e;(void)d;(void)k;(void)r;__builtin_trap();}
'''
    export = '''
uint64_t auth_ptr(uint64_t p,uint64_t m,uint64_t lo,uint64_t hi,int three,int v){CPUARMState e={{three,v}};ARMPACKey k={lo,hi};return pauth_auth(&e,p,m,&k,false,1,0,true);}
'''
    (output / 'auth-oracle.c').write_text(source[:source.index('#include')] + prefix + primitive + bridge + original + auth + export)
    build = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                            '-O2', '-shared', '-fPIC', str(output / 'auth-oracle.c'),
                            '-o', str(output / 'auth-oracle.so')], capture_output=True, text=True, timeout=30)
    (output / 'auth-build.json').write_text(json.dumps(dict(returncode=build.returncode, stderr=build.stderr), indent=2))
    if build.returncode: raise RuntimeError(build.stderr)
    oracle = ctypes.CDLL(str(output / 'auth-oracle.so')).auth_ptr
    oracle.argtypes = [ctypes.c_uint64] * 4 + [ctypes.c_int] * 2
    oracle.restype = ctypes.c_uint64
    rows = []
    for algorithm in ('qarma5', 'qarma3'):
        for version in ('base', 'v2'):
            c = lab_config(algorithm, version)
            pointer, modifier = owner_pac.B + 0x60324, owner_pac.B + 0xc8000
            signed = owner_pac.qarma.sign_canonical48(pointer, modifier, c['key_lo'], c['key_hi'], algorithm=algorithm, version=version)
            for label, candidate, tweak in [('valid', signed, modifier),
                                             ('corrupt-PAC', signed ^ (1 << 48), modifier),
                                             ('wrong-SP', signed, modifier + 16)]:
                result, matched = owner_pac.authenticate48(candidate, tweak, c['key_lo'], c['key_hi'], algorithm=algorithm, version=version)
                expected = oracle(candidate, tweak, c['key_lo'], c['key_hi'], algorithm == 'qarma3', 2 if version == 'v2' else 0)
                assert result == expected and matched == (label == 'valid')
                rows.append(dict(algorithm=algorithm, version=version, case=label,
                                 matched=matched, result=hex(result), qemu_result=hex(expected)))
    return rows


def run(api, output):
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)
    comparisons = compare_auth(api.artifact_root, output)
    B = api.B; sync = api.isb_sync; Stop = api.base.base.base.Stop
    source = api.monitors / 'sptm-metadata-fullstate-r178/checks.py'
    definitions = [n for n in ast.parse(source.read_text()).body
                   if isinstance(n, (ast.ClassDef, ast.FunctionDef))
                   and n.name in ('Memory', 'AcquireMemory', 'Arch', 'fixture')]
    ns = dict(B=B, IMAGE=api.monitors / 'sptm-interface-r26/normal-before.bin', adapter=api)
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), ns)
    records = []
    for corrupt in (False, True):
        class StackMemory(ns['Memory']):
            def read(self, pc, address, width):
                if pc == B + 0x8fbd4 and address == self.lr_slot:
                    assert width == 8
                    self.signed_saved_lr = self.integer(address)
                    if corrupt:
                        self.seed(address, self.signed_saved_lr ^ (1 << 48))
                        self.effects.append(['explicit-stack-PAC-corruption', hex(address), 48])
                return super().read(pc, address, width)
        backing, provider, state, _ = ns['fixture'](StackMemory)
        backing.lr_slot = state['sp'] - 8
        frame = backing.integer(B + 0x594e0); backing.seed(frame + 2, 0, 1)
        state['x'][:4] = [0x200000, 0, api.callbacks.KIND, 3]
        state['x'][30] = B + 0x60324; state['pc'] = owner_pac.SIGN
        original = copy.deepcopy(state)
        domain = api.ordered_memory.SerialOrderDomain(backing, name='explicit-owner-PAC-corrupt' if corrupt else 'explicit-owner-PAC')
        memory = api.ordered_arch.CompletionMemory(api.ordered_memory.OrderedMemory(backing, domain, actor='owner'),
                                                   completion_contract='synchronous-return')
        signed_arch = owner_pac.OwnerPACArch(provider, memory, state)
        held = copy.deepcopy(state)
        try:
            signed_arch.pac(owner_pac.SIGN, state, 'PACIBSP')
            raise AssertionError('unknown APIB context accepted')
        except owner_pac.OwnerPACError as exc:
            assert exc.why == 'NEED_EXPLICIT_OWNER_APIB_CONTEXT' and state == held
        signed_arch.config = lab_config()
        context, entries, accesses = architecture_inputs('retain', True)
        finite = api.tlbi_va.FiniteTLBIArch(signed_arch, memory, state,
                                          context=context, entries=entries, accesses=accesses)
        prior = api.ordered_arch.OrderedArch(finite, memory, state)
        nxs = api.dsb_nxs.NXSArch(prior, finite, memory, state, scope_inventory=dict(
            complete=True, ordinary_accesses='same-CompletionMemory-synchronous-return',
            tlbi_requests='same-finite-provider-complete', other_async_operations=[]))
        pipeline = dict(epoch=0, prefetched=[], visible_frontier=dict(pte_sequence=0, tlbi_ids=[], dsb_sequence=0))
        arch = sync.ISBArch(nxs, nxs, memory, state, inventory=None, pipeline=pipeline)
        route = api.Route(memory, arch, state)
        def stopped(call):
            try:
                call(); raise AssertionError('expected dependency stop')
            except (Stop, owner_pac.OwnerPACError) as exc:
                state['pc'] = exc.pc
                return dict(pc=hex(exc.pc), reason=exc.why)
        assert stopped(route.owner_8f7a8) == dict(pc=hex(sync.PC), reason='NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
        arch.inventory = dict(complete=True, translation_context=copy.deepcopy(context), other_context_changes=[],
                              code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH, brbe_enabled=False)
        if corrupt:
            final = stopped(lambda: sync.resume_86c0c(route, api.owner_successor))
            assert final == dict(pc=hex(owner_pac.AUTH), reason='UNSUPPORTED_OWNER_RETAB_AUTH_FAILURE_BRANCH'), final
            assert state['x'][30] == backing.signed_saved_lr ^ (1 << 48)
            assert signed_arch.active_context is not None
            assert not any(e['kind'] == 'owner-pac-authenticated' for e in signed_arch.events)
        else:
            sync.resume_86c0c(route, api.owner_successor)
            assert state['pc'] == B + 0x60324 and state['x'][30] == backing.signed_saved_lr
            assert state['sp'] == original['sp'] and state['x'][19:30] == original['x'][19:30]
            assert signed_arch.active_context is None and provider.stack == []
            token = dict(epoch=pipeline['epoch'], code_image=sync.IMAGE, compiled_dispatch=sync.DISPATCH)
            final = stopped(lambda: owner_pac.resume_caller_60324(route, token))
            assert final == dict(pc=hex(B + 0x60324), reason='NEED_EXPLICIT_CALLER_DAIFSET_STATE'), final
            assert not any(e[:3] == ['write', hex(B + 0x60324), 'daifset'] for e in provider.effects)
        sign = next(e for e in signed_arch.events if e['kind'] == 'owner-pac-signed')
        assert sign['result'] == backing.signed_saved_lr != original['x'][30]
        assert sign['modifier'] == original['sp'] and sign['pointer'] == original['x'][30]
        assert any(e[:3] == ['write', hex(B + 0x8f7c0), hex(backing.lr_slot)] for e in backing.effects)
        assert state['sp'] == original['sp'] and backing.integer(frame, 2) == 0
        assert not any(e[:2] == ['SYNTHETIC_PAC', hex(owner_pac.SIGN)] or
                       e[:2] == ['SYNTHETIC_PAC', hex(owner_pac.AUTH)] for e in provider.effects)
        records.append(dict(case='corrupt-saved-owner-signature' if corrupt else 'actual-owner-sign-save-restore-auth-return',
                            final_stop=final, signed_lr_slot=hex(backing.lr_slot), signed_saved_lr=hex(backing.signed_saved_lr),
                            x30=hex(state['x'][30]), sp=hex(state['sp']), key_material_logged=False,
                            pac_events=signed_arch.events, memory_effects=backing.effects,
                            architecture=provider.effects, ordered_events=domain.events))
    result = dict(result='PASS', new_cases=2, uid=os.getuid(), gid=os.getgid(),
                  auth_comparisons=comparisons, cases=records,
                  runtime='explicit laboratory APIB/QARMA configuration; non-owner PAC and CPU/TLB fixtures remain explicit',
                  reused_evidence='runs/sptm-release/20261209T211152.940962Z/checks.json')
    (output / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(result='PASS', new_cases=2, qemu_auth_comparisons=len(comparisons),
                          stops=[r['final_stop'] for r in records], output=str(output), uid=os.getuid())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root')
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    try: api = adapter.load_artifacts(args.artifact_root)
    except (ValueError, FileNotFoundError) as exc: parser.error(str(exc))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    output = (args.output_dir or Path(__file__).resolve().parents[2] / 'runs/sptm-owner-pac' / stamp).resolve()
    if output.is_relative_to(api.artifact_root): parser.error('output-dir must be separate from artifact-root')
    output.mkdir(parents=True, exist_ok=False)
    try: run(api, output)
    except BaseException:
        (output / 'failure.txt').write_text(traceback.format_exc()); raise


if __name__ == '__main__': main()
