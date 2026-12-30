/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Single-vCPU product trace. The translation helper supplies the packet PC
 * and the address past both operations of a parallel packet. */
enum {
    PRODUCT_TEXT = 0x02000120,
    PRODUCT_XIP_END = 0x020fc000, /* 1 MiB NOR minus the 16 KiB XIP offset */
};

typedef struct ProductMarker {
    char name[24];
    struct ProductMarker *next;
} ProductMarker;

typedef struct ProductPC {
    uint32_t count, sequential;
    struct ProductPC *link;
    ProductMarker *events;
} ProductPC;

static struct {
    FILE *file;
    ProductMarker markers[32];
    ProductPC *pcs, *used, *previous;
    uint32_t fallthrough;
    uint64_t begin, flushed, skipped;
    bool measuring;
    const char *flash;
} product_trace;

void pi32v2_product_trace_init(CPUPi32v2State *env)
{
    const char *spec = getenv("PI32_BENCH_MARKERS");
    const char *path = getenv("PI32_BENCH_TRACE");
    if (!spec || !*spec || !path || !*path) {
        pi32v2_fail(env, "missing product markers or trace path");
    }
    g_auto(GStrv) entries = g_strsplit(spec, ",", ARRAY_SIZE(product_trace.markers) + 1);
    unsigned count = g_strv_length(entries);
    if (count > ARRAY_SIZE(product_trace.markers)) {
        pi32v2_fail(env, "too many product markers");
    }
    product_trace.pcs = g_new0(ProductPC, (PRODUCT_XIP_END - PRODUCT_TEXT) / 2);
    // Prepend in reverse so events sharing a PC fire in command-line order.
    while (count) {
        unsigned i = --count;
        ProductMarker *marker = &product_trace.markers[i];
        char *name = entries[i];
        char *addr = strchr(name, ':');
        if (!addr || addr == name || (size_t)(addr - name) >= sizeof(marker->name)) {
            pi32v2_fail(env, "invalid product marker name");
        }
        *addr++ = '\0';
        char *end;
        errno = 0;
        uint64_t pc = g_ascii_strtoull(addr, &end, 16);
        if (errno || !g_ascii_isxdigit(*addr) || *end || (pc & 1) ||
            pc < PRODUCT_TEXT || pc >= PRODUCT_XIP_END || strpbrk(name, " \t\r\n")) {
            pi32v2_fail(env, "invalid product marker");
        }
        ProductPC *slot = &product_trace.pcs[(pc - PRODUCT_TEXT) / 2];
        g_strlcpy(marker->name, name, sizeof(marker->name));
        marker->next = slot->events;
        slot->events = marker;
    }
    product_trace.file = fopen(path, "w");
    if (!product_trace.file) {
        pi32v2_fail(env, "cannot open product trace");
    }
}

static void product_flush(CPUPi32v2State *env)
{
    // Only walk PCs visited since the last stage boundary.
    while (product_trace.used) {
        ProductPC *slot = product_trace.used;
        product_trace.used = slot->link;
        uint32_t pc = PRODUCT_TEXT + 2 * (slot - product_trace.pcs);
        int status = fprintf(product_trace.file, "%x %u %u\n", pc, slot->count, slot->sequential);
        if (status < 0) {
            pi32v2_fail(env, "cannot write product histogram");
        }
        product_trace.flushed += slot->count;
        slot->count = slot->sequential = 0;
    }
    product_trace.previous = NULL;
}

static void product_event(CPUPi32v2State *env, const char *name)
{
    if (*name == 'B') {
        if (product_trace.measuring) {
            pi32v2_fail(env, "nested product measurement");
        }
        product_trace.measuring = true;
        product_trace.begin = env->instructions;
        product_trace.flushed = product_trace.skipped = 0;
    }
    if (!product_trace.measuring) {
        return;
    }
    if (*name == '+' || *name == '-') {
        bool enter = *name == '+';
        if (enter == (product_trace.flash != NULL) ||
            (!enter && strcmp(product_trace.flash, name + 1))) {
            pi32v2_fail(env, "unpaired product Flash markers");
        }
        product_trace.flash = NULL;
        if (enter) {
            product_trace.flash = name + 1;
        }
        product_trace.previous = NULL;
        return;
    }
    // Calls are point observations, not new stages or breaks in execution.
    if (*name != '!') {
        product_flush(env);
    }
    int status = fprintf(product_trace.file, "@%s %" PRIu64 "\n", name, product_trace.skipped);
    if (status < 0) {
        pi32v2_fail(env, "cannot write product event");
    }
    if (*name == 'E') {
        uint64_t elapsed = env->instructions - product_trace.begin;
        if (product_trace.flash || product_trace.flushed + product_trace.skipped != elapsed) {
            pi32v2_fail(env, "incomplete product Flash interval or packet count mismatch");
        }
        product_trace.measuring = false;
        status = fflush(product_trace.file);
        if (status) {
            pi32v2_fail(env, "cannot flush product trace");
        }
    }
}

static void product_packet(CPUPi32v2State *env, uint32_t pc, uint32_t next)
{
    if (pc < PRODUCT_TEXT || pc >= PRODUCT_XIP_END || (pc & 1) || next > PRODUCT_XIP_END) {
        pi32v2_fail(env, "product execution outside guest text");
    }
    ProductPC *slot = &product_trace.pcs[(pc - PRODUCT_TEXT) / 2];
    /* Fire events before recording: include Begin and exclude End;
     * skip the '+' packet but charge the '-' packet. */
    for (ProductMarker *m = slot->events; m; m = m->next) {
        product_event(env, m->name);
    }
    if (!product_trace.measuring) {
        return;
    }
    if (product_trace.flash) {
        product_trace.skipped++;
        return;
    }
    if (product_trace.previous && pc == product_trace.fallthrough) {
        product_trace.previous->sequential++;
    }
    if (!slot->count) {
        slot->link = product_trace.used;
        product_trace.used = slot;
    }
    slot->count++;
    product_trace.previous = slot;
    product_trace.fallthrough = next;
}

void pi32v2_product_trace_finish(CPUPi32v2State *env)
{
    int status = fclose(product_trace.file);
    if (status || product_trace.measuring) {
        pi32v2_fail(env, "cannot close product trace or missing End marker");
    }
    product_trace.file = NULL;
    g_free(product_trace.pcs);
}
