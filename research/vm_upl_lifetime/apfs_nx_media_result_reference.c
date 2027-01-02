/* 21G93/21G101 normal IOMedia not-open write result for an active BSD block minor.
 *
 * Start at the access load after IOMedia's active check. The IOStorage
 * completion triple comes from the caller. The BSD callback's descriptor
 * complete, release, logging and biodone calls are service boundaries.
 * Public XNU references: IOService.cpp errnoFromReturn and vfs_bio.c
 * buf_size, buf_setresid and buf_seterror.
 */
#include <stdint.h>
#include <string.h>

enum media_phase {
    MEDIA_CALLBACK = 1,
    MEDIA_COMPLETE,
    MEDIA_RELEASE,
    MEDIA_LOG,
    MEDIA_RESIDUAL,
    MEDIA_TRANSLATE,
    MEDIA_ERROR,
    MEDIA_ERROR_FLAG,
    MEDIA_BIODONE
};

enum {
    BUF_FLAGS = 0x4c,
    BUF_ERROR = 0x54,
    BUF_SIZE = 0x5c,
    BUF_RESIDUAL = 0x60,
    BUF_HEADER_BYTES = 0x150,
    B_ERROR = 0x80000,
    ERRNO_BRANCH_OFFSET = 0x28,
    ERRNO_TABLE_OFFSET = 0x120,
    ERRNO_TEXT_BYTES = 0x1e8
};

static const uint32_t io_return_not_open = UINT32_C(0xe00002cd);

struct media_input {
    uint64_t buffer, action, parameter;
    uint64_t descriptor, minor_media, minor_name;
    uint64_t errno_text_address;
    uint32_t access;
};

struct media_event {
    uint64_t phase, args[5];
};

struct errno_lookup {
    uint64_t index, address, width, word, target;
};

struct media_result {
    uint64_t count;
    struct media_event events[MEDIA_BIODONE];
    const char *log_format, *log_reason;
    uint8_t header[BUF_HEADER_BYTES];
    struct errno_lookup translation;
};

static uint32_t read_u32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
        (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void write_u32(uint8_t *bytes, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t mov_immediate(uint32_t instruction)
{
    return (instruction >> 5) & UINT32_C(0xffff);
}

/* Read the retained errnoFromReturn switch and its single immediate return. */
static int translate_not_open(const uint8_t text[ERRNO_TEXT_BYTES], uint64_t base,
    uint32_t status, struct errno_lookup *lookup, uint32_t *error)
{
    const uint32_t mov_mask = UINT32_C(0xffe0001f);
    const uint32_t bias_lo = read_u32(text);
    const uint32_t bias_hi = read_u32(text + 4);
    const uint32_t compare = read_u32(text + 12);
    if ((bias_lo & mov_mask) != UINT32_C(0x52800008) ||
        (bias_hi & mov_mask) != UINT32_C(0x72a00008) ||
        (compare & UINT32_C(0xffc003ff)) != UINT32_C(0x7100021f))
        return 1;

    const uint32_t bias = mov_immediate(bias_lo) | (mov_immediate(bias_hi) << 16);
    const uint32_t index = status + bias;
    const uint32_t last = (compare >> 10) & UINT32_C(0xfff);
    if (index > last || last >= (ERRNO_TEXT_BYTES - ERRNO_TABLE_OFFSET) / 4)
        return 1;

    const uint32_t table_offset = ERRNO_TABLE_OFFSET + index * 4;
    const uint32_t word = read_u32(text + table_offset);
    int64_t target = ERRNO_BRANCH_OFFSET + (int64_t)word;
    if (word & UINT32_C(0x80000000))
        target -= INT64_C(0x100000000); /* ldrsw sign extends the displacement */
    if (target < 0 || target > ERRNO_TEXT_BYTES - 12 || target % 4)
        return 1;

    const uint32_t result = read_u32(text + target + 4);
    if (read_u32(text + target) != UINT32_C(0xd503249f) ||
        (result & mov_mask) != UINT32_C(0x52800000) ||
        read_u32(text + target + 8) != UINT32_C(0xd65f03c0))
        return 1;
    *error = mov_immediate(result);
    *lookup = (struct errno_lookup){index, base + table_offset, 4, word, base + target};
    return *error == 0;
}

int apfs_nx_media_result_reference(const struct media_input *in,
    const uint8_t header[BUF_HEADER_BYTES], const uint8_t errno_text[ERRNO_TEXT_BYTES],
    struct media_result *out)
{
    if (!in || !header || !errno_text || !out || in->access || in->parameter || !in->buffer ||
        !in->action || !in->descriptor || !in->minor_media)
        return 1;

    const uint32_t status = io_return_not_open;
    const uint64_t transferred = 0;
    *out = (struct media_result){0};
    memcpy(out->header, header, BUF_HEADER_BYTES);
    out->events[out->count++] = (struct media_event){
        MEDIA_CALLBACK, {in->action, in->buffer, in->parameter, status, transferred}};
    out->events[out->count++] = (struct media_event){MEDIA_COMPLETE, {in->descriptor, 0}};
    out->events[out->count++] = (struct media_event){MEDIA_RELEASE, {in->descriptor}};
    out->log_format = "%s: %s.\n";
    out->log_reason = "device is not open";
    out->events[out->count++] = (struct media_event){
        MEDIA_LOG, {in->minor_media, in->minor_name, status}};

    /* buf_size is read before translation. In this capture b_bcount and
     * b_bufsize happen to have equal values but distinct read addresses. */
    const uint32_t size = read_u32(out->header + BUF_SIZE);
    const uint32_t residual = size - (uint32_t)transferred;
    write_u32(out->header + BUF_RESIDUAL, residual);
    out->events[out->count++] = (struct media_event){
        MEDIA_RESIDUAL, {in->buffer + BUF_RESIDUAL, residual, in->buffer + BUF_SIZE, size}};

    uint32_t error;
    if (translate_not_open(errno_text, in->errno_text_address, status, &out->translation, &error))
        return 1;
    out->events[out->count++] = (struct media_event){
        MEDIA_TRANSLATE, {in->minor_media, status, error}};
    write_u32(out->header + BUF_ERROR, error);
    out->events[out->count++] = (struct media_event){MEDIA_ERROR, {in->buffer + BUF_ERROR, error}};
    const uint32_t flags = read_u32(out->header + BUF_FLAGS) | B_ERROR;
    write_u32(out->header + BUF_FLAGS, flags);
    out->events[out->count++] = (struct media_event){
        MEDIA_ERROR_FLAG, {in->buffer + BUF_FLAGS, flags}};
    out->events[out->count++] = (struct media_event){MEDIA_BIODONE, {in->buffer}};
    return 0;
}
