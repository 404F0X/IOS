/* IOStorageFamily e45fbe30 IOMedia.cpp:399-448, 508-665.
 * First reader-writer and its last close on active, writable media. Symbol
 * lookup, iteration, OSNumber allocation and collection operations use
 * their ordinary completed path. The category lookup finds no upper driver.
 * Lower IOStorage presence and open return are separate caller inputs.
 */
#include <stdint.h>

enum { PROVIDER_UNKNOWN, PROVIDER_ABSENT, PROVIDER_PRESENT };
enum { OPEN_NOT_RETURNED, OPEN_DENIED, OPEN_ACCEPTED };
enum { PENDING, COMPLETED, REJECTED, NOT_STARTED };
enum {
    LOOKUP_PROVIDER = 1,
    OPEN_PROVIDER,
    CLOSE_PROVIDER,
    SET_OPEN_PROPERTY,
    NUMBER_ACCESS,
    ADD_CLIENT,
    REMOVE_CLIENT,
    STORE_MEDIA_LEVEL,
    RELEASE_NUMBER,
    SCHEDULE_REGISTER
};
enum { WRITER = 2, READER_WRITER = 3, SHARED_LOCK = 4, MAX_ACTIONS = 8 };

struct media_balance_input {
    uint32_t request, aggregate, provider_level;
    uint32_t open_provider, open_return, close_provider;
    uint32_t open_options, close_options;
};

struct media_balance_state {
    uint32_t client_count, client_level, media_level, open_property, register_pending;
};

struct media_action {
    uint32_t kind, first, second;
};

struct media_transition {
    struct media_balance_state state;
    uint32_t status, count;
    struct media_action actions[MAX_ACTIONS];
};

struct media_balance {
    struct media_transition open, close;
};

static void emit(struct media_transition *step, uint32_t kind, uint32_t first, uint32_t second)
{
    step->actions[step->count++] = (struct media_action){kind, first, second};
}

static void first_open(const struct media_balance_input *in, struct media_transition *step)
{
    emit(step, LOOKUP_PROVIDER, 0, 0);
    if (in->open_provider == PROVIDER_UNKNOWN)
        return;
    if (in->open_provider == PROVIDER_PRESENT) {
        emit(step, OPEN_PROVIDER, in->open_options, in->provider_level);
        if (in->open_return == OPEN_NOT_RETURNED)
            return;
        if (in->open_return == OPEN_DENIED) {
            step->status = REJECTED;
            return;
        }
        emit(step, SET_OPEN_PROPERTY, 1, 0);
        step->state.open_property = 1;
    }

    emit(step, NUMBER_ACCESS, in->request, 32);
    emit(step, ADD_CLIENT, in->request, 0);
    step->state.client_count = 1;
    step->state.client_level = in->request;
    emit(step, STORE_MEDIA_LEVEL, in->provider_level, 0);
    step->state.media_level = in->provider_level;
    emit(step, RELEASE_NUMBER, 0, 0);
    step->status = COMPLETED;
}

static void last_close(const struct media_balance_input *in, struct media_transition *step)
{
    const uint32_t closing_access = step->state.client_level;
    /* Excluding the sole departing client leaves kIOStorageAccessNone. */
    const uint32_t level = 0;
    emit(step, LOOKUP_PROVIDER, 0, 0);
    if (in->close_provider == PROVIDER_UNKNOWN)
        return;
    if (in->close_provider == PROVIDER_PRESENT) {
        emit(step, CLOSE_PROVIDER, in->close_options, 0);
        emit(step, SET_OPEN_PROPERTY, 0, 0);
        step->state.open_property = 0;
    }

    emit(step, REMOVE_CLIENT, closing_access, 0);
    step->state.client_count = 0;
    step->state.client_level = 0;
    emit(step, STORE_MEDIA_LEVEL, level, 0);
    step->state.media_level = level;
    if (closing_access & WRITER) {
        emit(step, SCHEDULE_REGISTER, 1, 0);
        step->state.register_pending = 1;
    }
    step->status = COMPLETED;
}

int apfs_nx_media_balance_reference(const struct media_balance_input *in,
    struct media_balance *out)
{
    if (!in || !out ||
        (in->request != READER_WRITER && in->request != (READER_WRITER | SHARED_LOCK)) ||
        in->aggregate != in->request || in->provider_level != (in->aggregate & READER_WRITER) ||
        in->open_provider > PROVIDER_PRESENT || in->open_return > OPEN_ACCEPTED ||
        in->close_provider > PROVIDER_PRESENT ||
        (in->open_provider != PROVIDER_PRESENT && in->open_return != OPEN_NOT_RETURNED))
        return 1;

    *out = (struct media_balance){0};
    first_open(in, &out->open);
    out->close.state = out->open.state;
    if (out->open.status == COMPLETED)
        last_close(in, &out->close);
    else
        out->close.status = NOT_STARTED;
    return 0;
}
