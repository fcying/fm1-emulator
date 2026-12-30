/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "product-observer.inc"

/* Single CPU only. Count executed packets at runtime, not translated blocks. */
void HELPER(pi32v2_packet)(CPUPi32v2State *env, uint32_t address, uint32_t next)
{
    enum { base = 0x02000120, slots = 0x80000 };
    static struct { uint32_t n, seq; } hist[slots];
    static const char *names[] = { "extract", "match", "release" };
    static unsigned markers[4], index, window, prev, fallthrough;
    static uint64_t begin;
    static FILE *file;
    if (product_trace.file) {
        product_packet(env, address, next);
        return;
    }
    if (!file) {
        int parsed = sscanf(getenv("PI32_BENCH_MARKERS"), "%x:%x:%x:%x",
                            &markers[0], &markers[1], &markers[2], &markers[3]);
        if (parsed != 4 || !getenv("PI32_BENCH_TRACE")) {
            pi32v2_fail(env, "invalid trace settings");
        }
        file = fopen(getenv("PI32_BENCH_TRACE"), "w");
        if (!file) {
            pi32v2_fail(env, "cannot open histogram");
        }
    }
    if (window && address == fallthrough) {
        hist[prev].seq++;
    }
    if (address == markers[window]) {
        if (window) {
            uint64_t packets = 0;
            fprintf(file, "@ %u.%s\n", index, names[window - 1]);
            for (unsigned i = 0; i < slots; i++) {
                if (hist[i].n) {
                    packets += hist[i].n;
                    fprintf(file, "%x %u %u\n", base + 2 * i, hist[i].n, hist[i].seq);
                    hist[i].n = hist[i].seq = 0;
                }
            }
            int error = fflush(file);
            if (error || ferror(file) || packets != env->instructions - begin) {
                pi32v2_fail(env, "trace write or packet count mismatch");
            }
        }
        window++;
        if (window == 4) {
            window = 0;
            index++;
        }
        // Exclude the marker itself from both counts.
        begin = env->instructions + 1;
        fallthrough = 0;
        return;
    }
    if (window) {
        prev = (address - base) / 2;
        if (prev >= slots) {
            pi32v2_fail(env, "execution outside guest executable");
        }
        hist[prev].n++;
        fallthrough = next;
    }
}
