/* Boundary-tag heap lifecycle model. Addresses are guest addresses; no lift. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t U;
typedef struct { unsigned char *bytes; U base, length, head; } Heap;

static U get(Heap *h, U address) {
    U value;
    if (address < h->base || address - h->base > h->length - 8) return UINT64_MAX;
    memcpy(&value, h->bytes + address - h->base, 8);
    return value;
}
static void put(Heap *h, U address, U value) {
    if (address < h->base || address - h->base > h->length - 8) return;
    memcpy(h->bytes + address - h->base, &value, 8);
}
static U block_size(Heap *h, U address) { return get(h, address) & ~(U)3; }

static void remove_free(Heap *h, U address) {
    U prev = get(h, address + 8), next = get(h, address + 16);
    if (prev) put(h, prev + 16, next); else h->head = next;
    if (next) put(h, next + 8, prev);
    put(h, address + 8, 0);
    put(h, address + 16, 0);
}
static void mark_free(Heap *h, U address, U size) {
    put(h, address, size | (get(h, address) & 2) | 1);
    put(h, address + 8, 0);
    put(h, address + 16, 0);
    put(h, address + size, get(h, address + size) | 2);
    put(h, address + size - 8, size);
}
static void insert_free(Heap *h, U address) {
    U prev = 0, next = h->head, size = block_size(h, address);
    while (next && block_size(h, next) < size) {
        prev = next;
        next = get(h, next + 16);
    }
    put(h, address + 8, prev);
    put(h, address + 16, next);
    if (prev) put(h, prev + 16, address); else h->head = address;
    if (next) put(h, next + 8, address);
}

U method_heap_lifetime_free(unsigned char *bytes, U base, U length, U head, U pointer) {
    Heap state = {bytes, base, length, head}, *h = &state;
    U address = pointer - 8, size = block_size(h, address), next = address + size;
    mark_free(h, address, size);
    if (get(h, next) & 1) {
        U next_size = block_size(h, next);
        remove_free(h, next);
        size += next_size;
        mark_free(h, address, size);
    }
    if (get(h, address) & 2) {
        U prev = address - get(h, address - 8);
        remove_free(h, prev);
        size += block_size(h, prev);
        address = prev;
        mark_free(h, address, size);
    }
    insert_free(h, address);
    return h->head;
}

U method_heap_lifetime_allocate(unsigned char *bytes, U base, U length,
                                U *head, U request) {
    Heap state = {bytes, base, length, *head}, *h = &state;
    U need = (request + 15) & ~(U)7, address = h->head;
    if (need < 32) need = 32;
    while (address && block_size(h, address) < need) address = get(h, address + 16);
    if (!address) return 0;
    U total = block_size(h, address), flags = get(h, address) & 2;
    remove_free(h, address);
    if (total - need < 32) {
        put(h, address, total | flags);
        put(h, address + total, get(h, address + total) & ~(U)2);
    } else {
        U remaining = total - need, allocated = address + remaining;
        put(h, allocated, need | 2);
        put(h, address + total, get(h, address + total) & ~(U)2);
        mark_free(h, address, remaining);
        insert_free(h, address);
        address = allocated;
    }
    *head = h->head;
    return address + 8;
}
