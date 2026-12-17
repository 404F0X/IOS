"""Classify the retained r2 BootArgs bytes without treating tail bytes as RAM inventory.

Geometry follows the existing source-bound layout results: the software r2
writer publishes736 bytes, while the local AP consumer copies a fixed1152.
Only selected scalar fields are decoded; command-line storage is never read.
"""
import struct

PUBLIC_R2_BYTES = 736
SOFTWARE_TAIL_BYTES = 424
COPY_BYTES = PUBLIC_R2_BYTES + SOFTWARE_TAIL_BYTES
XNU_BYTES = 1152

# The existing21G93 arm_vm_handoff.c memory_prefix reads these four fields.
# The copy stage also copies all1152 bytes opaquely, without selecting layout
# by the revision/version values. The constants are offsets, not native inputs.
VM_FIELDS = (
    ("virtBase", 8, 8, 0x814FF00),
    ("physBase", 0x10, 8, 0x814FF00),
    ("memSize", 0x18, 8, 0x814FF14),
    ("memSizeActual", 0x478, 8, 0x814FF3C),
)


def _ranges(data, known_ranges):
    if known_ranges is None:
        known_ranges = ((0, len(data)),)
    positions = set()
    for lo, hi in known_ranges:
        if not 0 <= lo <= hi <= len(data):
            raise ValueError(("known range outside supplied bytes", lo, hi, len(data)))
        positions.update(range(lo, hi))
    return positions


def _spans(positions):
    result = []
    for value in sorted(positions):
        if result and result[-1][1] == value:
            result[-1][1] += 1
        else:
            result.append([value, value + 1])
    return result


def _field(data, known, name, offset, width, *, pc=None):
    if offset + width <= PUBLIC_R2_BYTES:
        origin = "public-r2-software-source"
    elif PUBLIC_R2_BYTES <= offset and offset + width <= COPY_BYTES:
        origin = "explicit-software-caller-tail"
    else:
        origin = "outside-retained-provenance"
    missing = _spans(set(range(offset, offset + width)) - known)
    result = dict(name=name, offset=offset, width=width, origin=origin,
                  bytes_known=not missing, missing_ranges=missing)
    if pc is not None:
        result["read_pc_offset"] = pc
    return result


def classify_boot_layout(data, *, known_ranges=None):
    """Return layout/provenance/precise holes for the retained software r2 case.

    ``known_ranges`` contains half-open offsets that actually exist. Passing a
    longer backing with holes never grants those bytes authority. This returns
    no payload, command-line text, or inferred native hardware capacity.
    """
    data = bytes(data)
    known = _ranges(data, known_ranges)
    revision = int.from_bytes(data[:2], "little") if {0, 1} <= known else None
    version = int.from_bytes(data[2:4], "little") if {2, 3} <= known else None
    fields = [_field(data, known, name, offset, width, pc=pc) for name, offset, width, pc in VM_FIELDS]
    first_missing = next((field for field in fields if not field["bytes_known"]), None)
    header_known = revision is not None and version is not None
    retained_r2 = header_known and revision == 2
    if not retained_r2:
        for field in fields:
            field["origin"] = "unclassified-source-layout"
    return dict(
        revision=revision, version=version,
        source_layout="software-r2-736" if retained_r2 else "unclassified",
        revision_named_in_public_xnu_header=revision in (1, 2) if revision is not None else None,
        version_named_in_public_xnu_header=version in (1, 2) if version is not None else None,
        source_layout_bytes=PUBLIC_R2_BYTES if retained_r2 else None,
        public_r2_range=[0, PUBLIC_R2_BYTES], explicit_software_tail_range=[PUBLIC_R2_BYTES, COPY_BYTES],
        xnu_lp64=dict(bytes=XNU_BYTES, command_storage_offset=108, command_storage_bytes=1024,
                      boot_flags_offset=0x470, mem_size_actual_offset=0x478),
        public_r2=dict(bytes=PUBLIC_R2_BYTES, command_storage_offset=108, command_storage_bytes=608,
                       boot_flags_offset=0x2D0, mem_size_actual_offset=0x2D8),
        xnu_geometry_matches_public_r2=False if retained_r2 else None,
        supplied_bytes=len(data), known_ranges=_spans(known),
        handoff_copy=dict(bytes=XNU_BYTES, missing_ranges=_spans(set(range(XNU_BYTES)) - known),
                          semantic_layout_check=False),
        vm_fields=fields,
        public_r2_actual_field=_field(data, known, "r2.memSizeActual", 0x2D8, 8),
        first_missing_vm_field=first_missing,
        copied_but_not_read_by_vm_prefix=["Revision", "Version", "topOfKernelData", "bootFlags"],
        native_capacity_known=False,
        native_capacity_gap="Authoritative native memSizeActual is absent; AP+0x478 is explicit software tail in this saved sample.",
        later_dependencies=["SPTMArgs pointer and physmap bounds", "SPTM first_avail_phys", "public libsptm rows and root PA"],
    )


def vm_prefix_inputs(data, *, known_ranges=None, memory_cap=None):
    """Return ordinary VM scalar inputs with independent byte/semantic status.

    X0's ``memory_cap`` is an explicit caller parameter; None stays unknown.
    Software-tail memSizeActual remains a software scalar even when readable.
    Effective sizes are evaluated only when the cap and four fields are known.
    """
    data = bytes(data)
    layout = classify_boot_layout(data, known_ranges=known_ranges)
    fields = {}
    for field in layout["vm_fields"]:
        scalar = dict(field)
        scalar["value"] = struct.unpack_from("<Q", data, field["offset"])[0] if field["bytes_known"] else None
        fields[field["name"]] = scalar
    if memory_cap is not None and not 0 <= memory_cap < 1 << 64:
        raise ValueError("memory_cap is not an unsigned64-bit explicit input")
    result = dict(fields=fields, memory_cap=memory_cap, cap_known=memory_cap is not None,
                  native_capacity_known=False, first_missing_vm_field=layout["first_missing_vm_field"],
                  rounded_software_mem_size=None, selected_software_mem_actual=None,
                  effective_software_mem_size=None, effective_software_max_mem_actual=None)
    if all(field["bytes_known"] for field in fields.values()):
        physical = fields["physBase"]["value"]
        size = ((((physical + fields["memSize"]["value"]) & ((1 << 64) - 1)) & ~0x3FFF) - physical) & ((1 << 64) - 1)
        actual = fields["memSizeActual"]["value"] or size
        result.update(rounded_software_mem_size=size, selected_software_mem_actual=actual)
        if memory_cap is not None:
            capped = memory_cap != 0 and size > memory_cap
            result.update(effective_software_mem_size=memory_cap if capped else size,
                          effective_software_max_mem_actual=memory_cap if capped else actual)
    return result
