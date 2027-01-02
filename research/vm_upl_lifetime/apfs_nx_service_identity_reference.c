/* Ordinary IOMedia byte layout and empty class-directory path in the
 * retained APFS runs. XNU 10063.141.1 IOService.cpp:6056-6100,6196-6208,
 * 6702-6720 and OSMetaClass.cpp:1157-1179 describe the public semantics.
 * This read-only model accepts declared object memory. A live class table,
 * instance enumeration, service publication and allocator state are separate.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define K(offset) (UINT64_C(0xfffffe0000000000) + (offset))
#define DICTIONARY_VPTR K(0x7a912d0)
#define SYMBOL_VPTR K(0x7a92ad0)
#define NUMBER_VPTR K(0x7a920d8)
#define PROVIDER_KEY K(0xaba2758)
#define PROPERTY_KEY K(0xaba4378)
#define NOTIFICATION_LOCK K(0xabf7c78)
#define RESOURCES_KEY K(0xaba3d20)
#define CLASS_LOCK K(0xaba1668)
#define CLASS_DIRECTORY K(0xabf75b8)
#define COMPATIBILITY_KEY K(0xaba2448)
#define MINOR_MASK UINT32_C(0xffffff)

typedef int (*read_memory)(void *, uint64_t, void *, size_t);

struct reader {
    read_memory read;
    void *context;
};

enum directory_stage {
    NEED_NOTIFICATION_LOCK = 1,
    NEED_RESOURCES_KEY,
    NEED_CLASS_LOCK,
    NEED_CLASS_DIRECTORY,
    NEED_COMPATIBILITY_KEY,
    EMPTY_CLASS_MISS,
    NEED_LIVE_CLASS_LOOKUP,
};

struct service_identity {
    uint32_t device_major, device_minor, criteria_major, criteria_minor;
    uint32_t same_device, stage, class_count, class_capacity;
    uint64_t provider, property_table, class_table, service;
    int32_t eligibility_errno;
};

int apfs_nx_service_pack_device(uint32_t major, uint32_t minor, uint32_t *device)
{
    if (!device || major > UINT8_MAX || minor > MINOR_MASK)
        return 0;
    *device = (major << 24) | minor;
    return 1;
}

int apfs_nx_service_same_device(uint32_t device, uint32_t major, uint32_t minor)
{
    return (device >> 24) == major && (device & MINOR_MASK) == minor;
}

static int word(const struct reader *bus, uint64_t address, size_t size, uint64_t *out)
{
    unsigned char bytes[8];
    if (!bus->read(bus->context, address, bytes, size))
        return 0;
    *out = 0;
    for (size_t i = 0; i < size; ++i)
        *out |= (uint64_t)bytes[i] << (8 * i);
    return 1;
}

#define REQUIRE(condition) do { if (!(condition)) return 0; } while (0)
#define READ(address, size, name) REQUIRE(word(bus, (address), (size), &(name)))

struct dictionary {
    uint64_t entries;
    uint32_t count, capacity, options;
};

static int dictionary_header(const struct reader *bus, uint64_t object,
    struct dictionary *dictionary)
{
    uint64_t vptr, flags, count, capacity, entries;
    REQUIRE(object);
    READ(object, 8, vptr);
    REQUIRE(vptr == DICTIONARY_VPTR);
    READ(object + 0x10, 4, flags);
    READ(object + 0x14, 4, count);
    READ(object + 0x18, 4, capacity);
    READ(object + 0x20, 8, entries);
    REQUIRE(count <= capacity && entries);
    *dictionary = (struct dictionary){entries, count, capacity, flags};
    return 1;
}

static int symbol_is(const struct reader *bus, uint64_t object, const char *name)
{
    uint64_t vptr, flags, data;
    unsigned char text[32];
    size_t length = strlen(name) + 1;
    REQUIRE(object && length <= sizeof(text));
    READ(object, 8, vptr);
    REQUIRE(vptr == SYMBOL_VPTR);
    READ(object + 0xc, 4, flags);
    REQUIRE((flags >> 14) == length);
    READ(object + 0x10, 8, data);
    return bus->read(bus->context, data, text, length) && !memcmp(text, name, length);
}

static int number32(const struct reader *bus, uint64_t object, uint32_t *result)
{
    uint64_t vptr, bits, value;
    REQUIRE(object);
    READ(object, 8, vptr);
    READ(object + 0xc, 4, bits);
    REQUIRE(vptr == NUMBER_VPTR && bits == 32);
    READ(object + 0x10, 8, value);
    REQUIRE(value <= UINT32_MAX);
    *result = (uint32_t)value;
    return 1;
}

static int matching_criteria(const struct reader *bus, uint64_t object,
    struct service_identity *out)
{
    struct dictionary outer, properties;
    uint64_t provider_key, property_key, key, value;
    REQUIRE(dictionary_header(bus, object, &outer) && outer.count == 2);
    READ(PROVIDER_KEY, 8, provider_key);
    READ(PROPERTY_KEY, 8, property_key);
    REQUIRE(symbol_is(bus, provider_key, "IOProviderClass"));
    REQUIRE(symbol_is(bus, property_key, "IOPropertyMatch"));
    for (uint32_t i = 0; i < outer.count; ++i) {
        READ(outer.entries + i * 16, 8, key);
        READ(outer.entries + i * 16 + 8, 8, value);
        if (key == provider_key)
            out->provider = value;
        else if (key == property_key)
            out->property_table = value;
    }
    REQUIRE(symbol_is(bus, out->provider, "IOMedia"));
    REQUIRE(dictionary_header(bus, out->property_table, &properties) && properties.count == 2);

    uint64_t major_number = 0, minor_number = 0;
    for (uint32_t i = 0; i < properties.count; ++i) {
        READ(properties.entries + i * 16, 8, key);
        READ(properties.entries + i * 16 + 8, 8, value);
        if (symbol_is(bus, key, "BSD Major"))
            major_number = value;
        else if (symbol_is(bus, key, "BSD Minor"))
            minor_number = value;
    }
    REQUIRE(number32(bus, major_number, &out->criteria_major));
    REQUIRE(number32(bus, minor_number, &out->criteria_minor));
    return out->criteria_major <= UINT8_MAX && out->criteria_minor <= MINOR_MASK;
}

static int lookup_empty_directory(const struct reader *bus,
    struct service_identity *out)
{
    struct dictionary classes;
    uint64_t pointer;
    out->stage = NEED_NOTIFICATION_LOCK;
    if (!word(bus, NOTIFICATION_LOCK, 8, &pointer) || !pointer)
        return 1;

    out->stage = NEED_RESOURCES_KEY;
    if (!word(bus, RESOURCES_KEY, 8, &pointer) || !pointer)
        return 1;
    REQUIRE(symbol_is(bus, pointer, "IOResources") && pointer != out->provider);

    out->stage = NEED_CLASS_LOCK;
    if (!word(bus, CLASS_LOCK, 8, &pointer) || !pointer)
        return 1;
    out->stage = NEED_CLASS_DIRECTORY;
    if (!word(bus, CLASS_DIRECTORY, 8, &out->class_table) || !out->class_table)
        return 1;
    REQUIRE(dictionary_header(bus, out->class_table, &classes) && (classes.options & 2));
    out->class_count = classes.count;
    out->class_capacity = classes.capacity;
    if (classes.count) {
        out->stage = NEED_LIVE_CLASS_LOOKUP;
        return 1;
    }

    /* No metaclass entry means no instance set and no instanceMatch call.
     * The compatibility fallback needs a distinct key in the criteria. */
    out->stage = NEED_COMPATIBILITY_KEY;
    if (!word(bus, COMPATIBILITY_KEY, 8, &pointer) || !pointer)
        return 1;
    REQUIRE(symbol_is(bus, pointer, "IOCompatibilityMatch"));
    out->stage = EMPTY_CLASS_MISS;
    out->service = 0;
    /* A72E214 branches on a non-null service; A72E218 supplies errno 1. */
    out->eligibility_errno = 1;
    return 1;
}

int apfs_nx_service_registry_reference(read_memory read, void *context,
    struct service_identity *criteria)
{
    REQUIRE(read && criteria && criteria->provider && criteria->property_table);
    const struct reader backing = {read, context};
    criteria->class_count = 0;
    criteria->class_capacity = 0;
    criteria->class_table = 0;
    criteria->service = 0;
    criteria->eligibility_errno = -1;
    return lookup_empty_directory(&backing, criteria);
}

int apfs_nx_service_identity_reference(uint32_t device, uint64_t criteria,
    uint32_t state, uint32_t options, read_memory read, void *context,
    struct service_identity *out)
{
    /* copyMatchingService: kIOServiceMatchedState, kIONotifyOnce. */
    REQUIRE(read && out && state == 4 && options == 1);
    const struct reader backing = {read, context};
    *out = (struct service_identity){
        .device_major = device >> 24, .device_minor = device & MINOR_MASK,
        .eligibility_errno = -1,
    };
    REQUIRE(matching_criteria(&backing, criteria, out));
    out->same_device = apfs_nx_service_same_device(device, out->criteria_major, out->criteria_minor);
    return apfs_nx_service_registry_reference(read, context, out);
}
