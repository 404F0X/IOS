#include "monitor_image_catalog.h"
#include <string.h>

static uint32_t u32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t u64(const uint8_t *p)
{
    return u32(p) | (uint64_t)u32(p + 4) << 32;
}
static int get(vm_monitor_read read, void *ctx, uint64_t address, void *data,
               size_t size, struct vm_monitor_catalog *out)
{
    if (size > UINT64_MAX - address || !read(ctx, address, data, size)) {
        out->failed_address = address;
        out->failed_width = size;
        return VM_MONITOR_UNREADABLE;
    }
    return VM_MONITOR_OK;
}
static int image(vm_monitor_read read, void *ctx, struct vm_monitor_image *out,
                 struct vm_monitor_catalog *catalog)
{
    uint8_t header[32], command[72];
    uint64_t offset = 32, end, highest = 0;
    int status, text = 0;
    status = get(read, ctx, out->header, header, sizeof(header), catalog);
    if (status) return status;
    if (u32(header) != 0xfeedfacf) return VM_MONITOR_BAD_IMAGE;
    out->commands = u32(header + 16);
    out->command_bytes = u32(header + 20);
    end = 32 + out->command_bytes;
    if (out->header > UINT64_MAX - end || out->commands > out->command_bytes / 8)
        return VM_MONITOR_BAD_IMAGE;
    for (uint64_t i = 0; i < out->commands; ++i) {
        uint32_t kind, width;
        if (offset > end || end - offset < 8) return VM_MONITOR_BAD_IMAGE;
        status = get(read, ctx, out->header + offset, command, 8, catalog);
        if (status) return status;
        kind = u32(command);
        width = u32(command + 4);
        if (width < 8 || (width & 7) || width > end - offset)
            return VM_MONITOR_BAD_IMAGE;
        if (kind == 0x19) {
            uint64_t base, size;
            static const uint8_t name[16] = "__TEXT";
            if (width < 72) return VM_MONITOR_BAD_IMAGE;
            status = get(read, ctx, out->header + offset, command, 72, catalog);
            if (status) return status;
            if ((uint64_t)u32(command + 64) > (width - 72) / 80)
                return VM_MONITOR_BAD_IMAGE;
            base = u64(command + 24);
            size = u64(command + 32);
            if (base > UINT64_MAX - size) return VM_MONITOR_BAD_IMAGE;
            if (base + size > highest) highest = base + size;
            if (memcmp(command + 8, name, 16) == 0) {
                if (text) return VM_MONITOR_BAD_IMAGE;
                out->unslid_base = base;
                text = 1;
            }
        } else if (kind == 0x1b || kind == 0x2a) {
            size_t size = kind == 0x1b ? 24 : 16;
            uint64_t field = kind == 0x1b ? VM_MONITOR_UUID : VM_MONITOR_SOURCE_VERSION;
            if (width != size || (out->fields & field)) return VM_MONITOR_BAD_IMAGE;
            status = get(read, ctx, out->header + offset, command, size, catalog);
            if (status) return status;
            if (kind == 0x1b) memcpy(out->uuid, command + 8, 16);
            else out->source_version = u64(command + 8);
            out->fields |= field;
        }
        offset += width;
    }
    if (offset != end || !text || highest < out->unslid_base)
        return VM_MONITOR_BAD_IMAGE;
    out->unslid_top = highest;
    out->slide = out->header - out->unslid_base; /* Mach-O modular slide. */
    out->slid_base = out->header;
    if (highest - out->unslid_base > UINT64_MAX - out->header)
        return VM_MONITOR_BAD_IMAGE;
    out->slid_top = out->header + highest - out->unslid_base;
    return VM_MONITOR_OK;
}

int vm_monitor_image_catalog(vm_monitor_read read, void *ctx, uint64_t args,
                             struct vm_monitor_catalog *out)
{
    uint8_t raw[48];
    int status;
    if (!read || !out) return VM_MONITOR_BAD_DEBUG;
    memset(out, 0, sizeof(*out));
    if (args > UINT64_MAX - 0x60) return VM_MONITOR_BAD_DEBUG;
    status = get(read, ctx, args + 0x60, raw, 8, out);
    if (status) return status;
    return vm_monitor_debug_catalog(read, ctx, u64(raw), out);
}

int vm_monitor_debug_catalog(vm_monitor_read read, void *ctx, uint64_t debug_header,
                             struct vm_monitor_catalog *out)
{
    uint8_t raw[48];
    int status;
    if (!read || !out) return VM_MONITOR_BAD_DEBUG;
    memset(out, 0, sizeof(*out));
    out->debug_header = debug_header;
    if (!out->debug_header) return VM_MONITOR_BAD_DEBUG;
    status = get(read, ctx, out->debug_header, raw, sizeof(raw), out);
    if (status) return status;
    out->version = u32(raw + 4);
    out->count = u64(raw + 8);
    if (memcmp(raw, "DEBG", 4) || out->version != 2 || out->count != 3)
        return VM_MONITOR_BAD_DEBUG;
    out->images[0].header = u64(raw + 16);
    out->bootkc_header = u64(raw + 24);
    out->images[1].header = u64(raw + 32);
    out->optional_debug = u64(raw + 40);
    for (size_t i = 0; i < 2; ++i) {
        if (!out->images[i].header) return VM_MONITOR_BAD_IMAGE;
        status = image(read, ctx, &out->images[i], out);
        if (status) return status;
    }
    return VM_MONITOR_OK;
}
