"""Readable pool/lookup model used only to compare target-produced memory.

This model does not write target state or supply a service result.
The lifted complete functions remain the execution path.
"""

SLOT_SIZE = 0xF0


def construction_plan(count):
    if count < 2:
        raise ValueError('owner constructor requires slot0 plus at least one worker')
    return dict(reserved_name='TASKTERMINATOR', reserved_priority=62,
                available_indices=list(range(1, count)))


def lookup(get, owner, thread_handle):
    """38088: after real mutex guard, compare +48 handles and return +60 arg.

    A zero handle is first resolved by target 9c040 to the current thread
    pointer. Numeric thread IDs are a different ABI, used by accounting.
    """
    count, pool = get(owner+0x90), get(owner+0x78)
    found = None
    for index in range(1, count):
        slot = pool+index*SLOT_SIZE
        if get(slot+0x48) == thread_handle:
            found = get(slot+0x60)
    if found is None:
        raise LookupError('target assertion: no registered wrapper for thread handle')
    return found
