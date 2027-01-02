"""Real vm_map zone producer over the retained, paused component state.

This is a separate initializer invocation within the existing component ABI
experiment.  Its caller/stack are explicit inputs; the suspended allocation,
page-wait and wakeup Frames are archived unchanged, not returned by a stub.
"""
import ast, pathlib, copy

setup = pathlib.Path(__file__).with_name('same_domain_page_check.py')
nodes = []
for node in ast.parse(setup.read_text()).body:
    if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
        break
    nodes.append(node)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(setup)+':engine-only', 'exec'))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from research.apfs_pageout.available_retype import component_provenance

SOURCE = pathlib.Path('runs/apfs-available-retype-vm/component-map-entry-state.json')
saved = json.loads(SOURCE.read_text())
CALLER_SOURCE = pathlib.Path('runs/apfs-available-retype-vm/component-kmem-state.json')
caller_saved = json.loads(CALLER_SOURCE.read_text())
STACK = 0x340000
ZONE_ARRAY = B + 0xab60f40
ENTRY_ZONE = ZONE_ARRAY + 16 * 0xc0


def restore(state=saved):
    b, a, f = prepare()
    b.regions = {int(k, 16): bytearray.fromhex(v) for k, v in state['memory'].items()}
    b.image.overlay = {int(k, 16): v for k, v in state['image_overlay'].items()}
    b.uninitialized = set(state['uninitialized'])
    a.pac.tokens = {(k, m, t): p for k, m, t, p in state['software_pac_tokens']}
    a.registers = dict(state['architecture_registers'])
    restore_frame(f, state['frame'])
    return b, a, f


def producer():
    # Fork the retained real caller entry. Its first allocation has not yet
    # incremented preemption or cached null zone arguments. The later failed
    # Frame remains archived verbatim in every checkpoint. Re-entering that
    # faulting load would keep its stale X0=0 even after zone publication.
    b, a, f = restore(caller_saved)
    assert f.pc == B+0x80d6b34 and val(b, THREAD+0x1a8, 4) == 3
    assert val(b, ENTRY_ZONE) == val(b, ENTRY_ZONE+8) == 0
    # These immutable block invoke fields remain raw chained encodings in an
    # inherited anonymous image page. Resolve the firmware's own fixup records
    # through their decoded target and address-diversified IA signing. This
    # invoke ABI uses the full field address as BLRAA's modifier (zero extra
    # discriminator); keep it intact in the software PAC identity too.
    for field in (B+0x79d6768, B+0x79d67a8):
        record = fixups[field]
        assert val(b, field) == record['raw']
        assert (record['auth'], record['addrdiv'], record['key'], record['diversity']) == (1, 1, 0, 0)
        put(b, field, a.pac.sign(record['target'], field, 'ia'))
    b.declare(STACK, bytes(0x10000))
    f.pc = B+0x8735094
    f.sp = STACK+0xf000
    f.x[30] = RETURN
    return b, a, f


def consumer(state):
    b, a, f = state
    assert f.pc == B+0x87350ec and val(b, THREAD+0x1a8, 4) == 3
    restore_frame(f, caller_saved['frame'])
    return b, a, f


def save_checkpoint(name, state):
    b, a, f = state
    dump(name, b, a, f)
    path = OUT/(name+'.json')
    data = json.loads(path.read_text())
    data.update(component_provenance(), source_checkpoint=str(SOURCE),
        retained_caller_checkpoint=str(CALLER_SOURCE),
        continuation='fork retained vm_map_find_space entry; archived faulting Frame remains suspended',
        initializer_caller='explicit vm_map_init function ABI',
        explicit_inputs=['separate 64KiB LAB initializer stack at 0x340000',
            'firmware chained fixups for untouched vm_map_init block invoke fields 79d6768/79d67a8'],
        uninitialized=sorted(b.uninitialized),
        paused_map_entry_frame=saved['frame'],
        paused_map_entry_normal_memory_ordering=saved['normal_memory_ordering'],
        paused_map_entry_error=dict(pc=hex(B+0x8088ee4), address='0x40', preemption_before=3, preemption_after=4),
        paused_wakeup_frame=saved['paused_wakeup_frame'],
        retained_page_wait_frame=saved['retained_page_wait_frame'],
        original_boot_panic_checkpoint=saved['original_boot_panic_checkpoint'],
        producer_checkpoint=saved['producer_checkpoint'])
    path.write_text(json.dumps(data, indent=2)+'\n')
    return path
