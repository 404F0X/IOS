# SPDX-License-Identifier: LGPL-2.1-or-later
# Python adaptation of QEMU v9.2.0 target/arm/tcg/pauth_helper.c.
# Original Copyright (c) 2019 Linaro, Ltd.; see README.md for provenance.
# Modified 2026-12-09: Python nibble-list implementation and bounded VA48 API.
# This library is distributed WITHOUT ANY WARRANTY; see COPYING.LESSER.
"""Explicit QARMA3/5 PAC primitive; no Apple implementation-defined fallback."""
MASK = (1 << 64) - 1
SHUFFLE = (13, 6, 11, 0, 7, 12, 1, 10, 8, 3, 14, 5, 2, 9, 4, 15)
INVERSE = tuple(SHUFFLE.index(i) for i in range(16))
TWEAK = (4, 5, 6, 7, 11, 2, 3, 8, 12, 13, 14, 15, 0, 1, 10, 9)
ROTATED = frozenset((2, 4, 7, 11, 12, 14, 15))
SUB = (11, 6, 8, 15, 12, 0, 9, 14, 3, 7, 4, 5, 13, 2, 1, 10)
INV_SUB = tuple(SUB.index(i) for i in range(16))
SUB1 = (10, 13, 14, 6, 15, 7, 3, 5, 9, 8, 0, 12, 11, 1, 2, 4)
RC = (0, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89, 0x452821e638d01377)


def cells(value):
    return [(value >> (4 * k)) & 15 for k in range(16)]


def pack(values):
    return sum(v << (4 * k) for k, v in enumerate(values))


def permute(value, order):
    n = cells(value)
    return pack(n[k] for k in order)


def substitute(value, table):
    return pack(table[n] for n in cells(value))


def mix(value):
    n, result = cells(value), [0] * 16
    def rol(v, shift):
        return ((v << shift) | (v >> (4 - shift))) & 15
    for col in range(4):
        a, b, c, d = (n[col + 4 * row] for row in range(4))
        result[col] = rol(d, 1) ^ rol(c, 2) ^ rol(b, 1)
        result[col + 4] = rol(d, 2) ^ rol(c, 1) ^ rol(a, 1)
        result[col + 8] = rol(d, 1) ^ rol(b, 1) ^ rol(a, 2)
        result[col + 12] = rol(c, 1) ^ rol(b, 2) ^ rol(a, 1)
    return pack(result)


def tweak(value, *, inverse=False):
    n, result = cells(value), [0] * 16
    for dst, src in enumerate(TWEAK):
        v = n[dst] if inverse else n[src]
        if dst in ROTATED:
            v = (((v << 1) & 15) | ((v & 1) ^ (v >> 3)) if inverse else
                 (v >> 1) | (((v ^ (v >> 1)) & 1) << 3))
        result[src if inverse else dst] = v
    return pack(result)


def u64(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError('explicit unsigned 64-bit value required')
    return value


def compute(data, modifier, key_lo, key_hi, *, algorithm):
    for v in (data, modifier, key_lo, key_hi):
        u64(v)
    if algorithm not in ('qarma5', 'qarma3'):
        raise ValueError('explicit QARMA algorithm required; Apple impdef is unknown')
    iterations = 2 if algorithm == 'qarma3' else 4
    forward = SUB1 if algorithm == 'qarma3' else SUB
    reverse = SUB1 if algorithm == 'qarma3' else INV_SUB
    modified_hi = ((key_hi << 63) | ((key_hi >> 1) ^ (key_hi >> 63))) & MASK
    running, value = modifier, data ^ key_hi
    for index in range(iterations + 1):
        value ^= key_lo ^ running ^ RC[index]
        if index:
            value = mix(permute(value, SHUFFLE))
        value = substitute(value, forward)
        running = tweak(running)
    value ^= modified_hi ^ running
    value = substitute(mix(permute(value, SHUFFLE)), forward)
    value = mix(permute(value, SHUFFLE)) ^ key_lo
    value = substitute(permute(value, INVERSE), reverse)
    value = permute(mix(value), INVERSE) ^ key_hi ^ running
    for index in range(iterations + 1):
        value = substitute(value, reverse)
        if index < iterations:
            value = permute(mix(value), INVERSE)
        running = tweak(running, inverse=True)
        value ^= RC[iterations - index] ^ key_lo ^ running ^ 0xc0ac29b7c97c50dd
    return value ^ modified_hi


def sign_canonical48(pointer, modifier, key_lo, key_hi, *, algorithm, version):
    u64(pointer)
    low = pointer & ((1 << 48) - 1)
    canonical = low | (MASK ^ ((1 << 48) - 1)) if low & (1 << 47) else low
    if pointer != canonical:
        raise ValueError('only canonical VA48, TBI-off pointers supported')
    if version not in ('base', 'v2'):
        raise ValueError('explicit supported PAuth version required')
    pac = compute(pointer, modifier, key_lo, key_hi, algorithm=algorithm)
    if version == 'v2':
        pac ^= pointer
    mask = MASK ^ (((1 << 48) - 1) | (1 << 55))
    return (pointer & ((1 << 48) - 1)) | (pointer & (1 << 55)) | (pac & mask)
