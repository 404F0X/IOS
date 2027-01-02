#ifndef SPTM_BOOT_ALLOCATOR_H
#define SPTM_BOOT_ALLOCATOR_H
#include <stddef.h>
#include <stdint.h>

/* 59200/59204, 59208/5920c, 59210/59214. */
struct sptm_boot_pool {
    uint32_t first_page;
    uint32_t used_pages;
};
/* a5a60+i*18: address conversion rows consumed by 87334 and 87a74. */
struct sptm_boot_region {
    uint64_t physical_base;
    uint64_t virtual_base;
    uint32_t page_count;
    uint32_t unknown_14;
};
/* Dense table at *594e0. Unknown fields are kept as bytes, not guessed. */
struct sptm_page_metadata {
    uint8_t unknown_00[2];
    uint8_t kind;                 /* 87544 STRB */
    uint8_t unknown_03[5];
    uint16_t unmap_refcount_08;   /* 87918 LDADDH */
    uint8_t granule_selector;     /* 86cb4 LDRB */
    uint8_t unknown_0b[5];
};
_Static_assert(sizeof(struct sptm_boot_pool)==8,"pool stride");
_Static_assert(sizeof(struct sptm_boot_region)==24,"region stride");
_Static_assert(offsetof(struct sptm_boot_region,page_count)==16,"region page count");
_Static_assert(sizeof(struct sptm_page_metadata)==16,"dense metadata stride");
_Static_assert(offsetof(struct sptm_page_metadata,kind)==2,"metadata kind");
_Static_assert(offsetof(struct sptm_page_metadata,unmap_refcount_08)==8,"metadata refcount");
_Static_assert(offsetof(struct sptm_page_metadata,granule_selector)==10,"metadata granule");

/* Addresses are target VAs/PAs, never host pointers. Callbacks return zero
 * on success and preserve committed writes if a later operation fails. */
typedef int (*alloc_read_fn)(void *, uint64_t, void *, uint64_t);
typedef int (*alloc_write_fn)(void *, uint64_t, const void *, uint64_t);
typedef int (*alloc_service_fn)(void *, uint64_t, uint64_t, uint64_t, uint64_t *);
struct alloc_services {
    void *context;
    alloc_read_fn read;
    alloc_write_fn write;
    /* 8d558 PA-to-VA fallback; 877a8 permission; 8789c unmap. */
    alloc_service_fn service;
};
struct alloc_result {
    uint64_t physical;
    uint64_t stop_pc;
};
int sptm_boot_allocate(const struct alloc_services *, uint64_t image_base,
                       uint32_t kind, uint32_t pages, uint32_t pool,
                       struct alloc_result *);
#endif
