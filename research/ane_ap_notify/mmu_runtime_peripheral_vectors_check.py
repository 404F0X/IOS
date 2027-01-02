"""Exercise only the new SHL.2S/CMLT.2S/BSL.8B codegen against Unicorn."""
from __future__ import annotations
import argparse,ast,ctypes as C,inspect,json,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn import arm64_const as A
import mmu_runtime_cache as runtime


ACTUAL={0x98380:'00543f0f',0x9838c:'00a8a00e',0x98398:'401c612e'}


def production_cases(decoded):
    """Extract the real builder loop through cache.build's existing hook.

    No parent builder or guest executes. The exact production branch emits
    every tested C body, including register aliases and immediate decoding.
    """
    previous=runtime.prior.build
    def capture(args):
        return __import__('inspect').getsource(pool.builder.build)
    runtime.prior.build=capture
    try:source=runtime.build(None)
    finally:runtime.prior.build=previous
    loops=[node for node in ast.walk(ast.parse(source))
           if isinstance(node,ast.For)and isinstance(node.target,ast.Name)
           and node.target.id=='instruction'and isinstance(node.iter,ast.Name)
           and node.iter.id=='decoded']
    assert len(loops)==1
    namespace=dict(decoded=decoded,cases=[],custom=[],ordinary=[])
    exec(compile(ast.Module(body=loops,type_ignores=[]),__file__+':production-loop','exec'),namespace)
    assert not namespace['ordinary'],[(i.mnemonic,i.op_str)for i in namespace['ordinary']]
    return namespace['cases']


def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    target_path=args.output/'generated-target.json'
    assert not target_path.exists(),'target already saved; consume checks.json without replay'
    raw=args.payload.read_bytes();image=runtime.pool.macho(raw)
    for pc,word in ACTUAL.items():
        assert runtime.pool.read_va(raw,image['segments'],pc,4).hex()==word
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};tests=[];next_pc=0x100000
    def instruction(word,pc=None):
        nonlocal next_pc
        if pc is None:pc=next_pc;next_pc+=4
        data=word.to_bytes(4,'little');decoded=list(decoder.disasm(data,pc))
        assert len(decoded)==1
        words[pc]=decoded[0]
        return pc
    original=[instruction(int.from_bytes(bytes.fromhex(word),'little'),pc)for pc,word in ACTUAL.items()]
    def initial():
        return bytearray((index*73+index//7+0x91)&255 for index in range(32*16))
    def lanes(state,reg,left,right):
        state[reg*16:reg*16+8]=left.to_bytes(4,'little')+right.to_bytes(4,'little')
    def add(name,pcs,state):tests.append(dict(name=name,pcs=pcs,initial=bytes(state).hex()))
    base_shl=int.from_bytes(bytes.fromhex(ACTUAL[0x98380]),'little')
    base_cmlt=int.from_bytes(bytes.fromhex(ACTUAL[0x9838c]),'little')
    base_bsl=int.from_bytes(bytes.fromhex(ACTUAL[0x98398]),'little')
    for pc in original:add('actual-'+hex(pc),[pc],initial())
    add('actual-three-instruction-dataflow',original,initial())
    for shift in (0,1,31):
        for d,n in ((0,0),(3,7),(31,31),(31,0)):
            word=(base_shl&~(31|(31<<5)|(63<<16)))|d|(n<<5)|((32+shift)<<16)
            state=initial();lanes(state,n,0x80000001,0x7fffffff)
            add(f'shl-{shift}-v{d}-v{n}',[instruction(word)],state)
    for d,n in ((0,0),(4,2),(31,31),(31,0)):
        for left,right in ((0,0x7fffffff),(0x80000000,0xffffffff),(0xffffffff,1)):
            word=(base_cmlt&~(31|(31<<5)))|d|(n<<5)
            state=initial();lanes(state,n,left,right)
            add(f'cmlt-v{d}-v{n}-{left:x}-{right:x}',[instruction(word)],state)
    for d,n,m in ((0,2,1),(0,0,1),(0,1,0),(0,0,0),(4,2,2),(31,0,31),(31,31,0)):
        for mask in (0,0xffffffffffffffff,0x80aa55f00f01007f):
            word=(base_bsl&~(31|(31<<5)|(31<<16)))|d|(n<<5)|(m<<16)
            state=initial();state[d*16:d*16+8]=mask.to_bytes(8,'little')
            add(f'bsl-v{d}-v{n}-v{m}-{mask:x}',[instruction(word)],state)
    experiment=dict(hypothesis='the three new SIMD production branches match AArch64 lane/bit selection, input aliases, and zero upper64',
        finite_function_ABI=True,actual_words=ACTUAL,cases=len(tests),parent_guest_instructions=0,
        existing_cache_cases_replayed=0,native_CPU_values_provided=False,
        Unicorn_function_ABI=dict(CPACR_EL1='0x300000',SIMD_enabled=True))
    runtime.pool.write(args.output/'experiment.json',experiment)
    cases=production_cases(list(words.values()))
    source='#include <stdint.h>\n#include <string.h>\ntypedef struct { uint8_t q[32][16]; } State;\n'
    source+='int vector_step(uint64_t pc,void *registers){State*s=registers;switch(pc){\n'+'\n'.join(cases)+'\ndefault:return 1;}return 0;}\n'
    generated=args.output/'generated.c';generated.write_text(source)
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(generated),'-o',str(args.output/'generated.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'generated.so').resolve()))
    lib.vector_step.argtypes=[C.c_uint64,C.c_void_p];lib.vector_step.restype=C.c_int
    for case in tests:
        state=(C.c_ubyte*512).from_buffer_copy(bytes.fromhex(case['initial']))
        for pc in case['pcs']:assert lib.vector_step(pc,state)==0
        case['generated_result']=bytes(state).hex()
    receipt=[dict(pc=hex(pc),word=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)for pc,i in words.items()]
    runtime.pool.write(target_path,dict(experiment=experiment,words=receipt,cases=tests,C_command=command))
    check_saved(args,runtime.pool.read(target_path))


def check_saved(args,target):
    # Target outputs are durable before the independent original-word engine.
    tests=target['cases'];words={int(row['pc'],16):bytes.fromhex(row['word'])for row in target['words']}
    machine=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    machine.reg_write(A.UC_ARM64_REG_CPACR_EL1,0x300000)
    for page in sorted({pc&~0xfff for pc in words}):machine.mem_map(page,0x1000)
    for pc,data in words.items():machine.mem_write(pc,data)
    instructions=0
    for case in tests:
        start=bytes.fromhex(case['initial'])
        for reg in range(32):machine.reg_write(getattr(A,'UC_ARM64_REG_Q'+str(reg)),int.from_bytes(start[reg*16:reg*16+16],'little'))
        for pc in case['pcs']:machine.emu_start(pc,pc+4,count=1);instructions+=1
        actual=b''.join(machine.reg_read(getattr(A,'UC_ARM64_REG_Q'+str(reg))).to_bytes(16,'little')for reg in range(32))
        assert actual.hex()==case['generated_result'],case['name']
    report=dict(status='PASS_NEW_PERIPHERAL_VECTOR_CODEGEN',cases=len(tests),new_original_instructions=instructions,
        production_generator=True,full_32_vector_registers_equal=True,upper64_and_aliases_checked=True,
        target_saved_before_Unicorn=True,parent_guest_instructions=0,existing_cache_cases_replayed=0,
        target=str(args.output/'generated-target.json'),tested_mnemonics=['shl .2s','cmlt .2s,#0','bsl .8b'])
    runtime.pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-peripheral-vectors'))
    parser.add_argument('--resume',action='store_true',help='compare the saved C target without regenerating it')
    args=parser.parse_args()
    if args.resume:check_saved(args,runtime.pool.read(args.output/'generated-target.json'))
    else:check(args)
