/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Synchronous, opt-in host services for a trusted single-CPU guest.
 * Guest handles are table indices, never host file descriptors. */
#include <glib/gstdio.h>

enum {
    SEMI_OPEN = 1,
    SEMI_CLOSE = 2,
    SEMI_WRITE = 5,
    SEMI_READ = 6,
    SEMI_SEEK = 10,
    SEMI_GET_CMDLINE = 0x15,
    SEMI_EXIT = 0x20,
    SEMI_FIRST_FILE = 3,
    SEMI_IO_LIMIT = 1024 * 1024,
};

static struct {
    bool used;
    int fd;
} semihost_files[32];

/* Check the entire interval before any address-space access. In particular,
 * a guest pointer must never cause a second MMIO transaction. */
static bool semihost_span(FM1PocState *m, uint32_t addr, uint32_t len,
                          bool writable)
{
    uint64_t end = (uint64_t)addr + len;

    if (addr >= 0x01c00000 && end <= 0x01c80000 &&
        end - 0x01c00000 <= MACHINE(m)->ram_size) {
        return true;
    }
    if (addr >= PRODUCT_WORK_BASE && end <= PRODUCT_COUNT_BASE) {
        return true;
    }
    return !writable && addr >= 0x02000120 &&
           end <= FM1_NOR_XIP_BASE + FM1_NOR_XIP_SIZE &&
           fm1_nor_xip_enabled(&m->nor);
}

static int32_t semihost_open(FM1PocState *m, uint32_t addr, uint32_t len)
{
    char path[4096];
    struct stat st;
    unsigned slot;
    int fd, flags = O_RDONLY | O_BINARY;

    if (!len || len >= sizeof(path) || !semihost_span(m, addr, len, false)) {
        return -1;
    }
    MemTxResult tx = address_space_read(&address_space_memory, addr, MEMTXATTRS_UNSPECIFIED,
                                        path, len);
    if (tx != MEMTX_OK || memchr(path, 0, len)) {
        return -1;
    }
    path[len] = '\0';
    for (slot = 0; slot < ARRAY_SIZE(semihost_files); slot++) {
        if (!semihost_files[slot].used) {
            break;
        }
    }
    if (slot == ARRAY_SIZE(semihost_files)) {
        return -1;
    }
    /* Never wait for a FIFO writer before we can check the opened inode. */
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    fd = g_open(path, flags, 0);
    if (fd < 0) {
        return -1;
    }
    int status = fstat(fd, &st);
    if (status || !S_ISREG(st.st_mode)) {
        g_close(fd, NULL);
        return -1;
    }
    semihost_files[slot].fd = fd;
    semihost_files[slot].used = true;
    return SEMI_FIRST_FILE + slot;
}

static int32_t semihost_seek(int fd, int32_t offset, uint32_t whence)
{
    struct stat st;
    int64_t base;

    switch (whence) {
    case 0:
        base = 0;
        break;
    case 1:
        base = lseek(fd, 0, SEEK_CUR);
        break;
    case 2: {
        int status = fstat(fd, &st);
        if (status) {
            return -1;
        }
        base = st.st_size;
        break;
    }
    default:
        return -1;
    }
    /* Reject unrepresentable results before moving the file position. */
    if (base < 0 || base > (int64_t)INT32_MAX - offset || base + offset < 0) {
        return -1;
    }
    int32_t target = base + offset;
    return lseek(fd, target, SEEK_SET);
}

/* Map only validated direct memory. Unmapping a READ publishes just the
 * bytes actually read, including dirty tracking and code invalidation. */
static int32_t semihost_transfer(FM1PocState *m, int fd, FILE *output,
                                 uint32_t addr, uint32_t count)
{
    bool to_guest = !output;
    hwaddr length = count;
    int32_t result = -1;
    void *data;

    if (!count) {
        return 0;
    }
    if (count > SEMI_IO_LIMIT || !semihost_span(m, addr, count, to_guest)) {
        return -1;
    }
    data = address_space_map(&address_space_memory, addr, &length, to_guest,
                             MEMTXATTRS_UNSPECIFIED);
    if (!data) {
        return -1;
    }
    if (length == count) {
        if (to_guest) {
            result = read(fd, data, count);
        } else {
            size_t written = fwrite(data, 1, count, output);
            int status = fflush(output);
            if (!status && !ferror(output)) {
                result = written;
            }
        }
    }
    address_space_unmap(&address_space_memory, data, length, to_guest, MAX(result, 0));
    return result;
}

static int32_t semihost_cmdline(FM1PocState *m, uint32_t addr, uint32_t capacity)
{
    const char *text = getenv("PI32_CMDLINE");
    size_t length;

    if (!capacity || !semihost_span(m, addr, capacity, true)) {
        return -1;
    }
    if (!text) {
        text = "guest";
    }
    length = strnlen(text, capacity);
    if (length == capacity) {
        return -1;
    }
    MemTxResult tx = address_space_write(&address_space_memory, addr, MEMTXATTRS_UNSPECIFIED,
                                         text, length + 1);
    if (tx != MEMTX_OK) {
        return -1;
    }
    return length;
}

/* Four little-endian words: operation, arg0, arg1, arg2. Snapshot all
 * arguments before dispatch; only word zero is replaced by the result. */
static void semihost_request(CPUPi32v2State *env, uint32_t address)
{
    FM1PocState *m = env_archcpu(env)->machine;
    uint8_t request[16];
    int32_t result = -1;

    if ((address & 3) || !semihost_span(m, address, sizeof(request), true)) {
        pi32v2_fail(env, "invalid semihost request address");
    }
    MemTxResult tx = address_space_read(&address_space_memory, address, MEMTXATTRS_UNSPECIFIED,
                                        request, sizeof(request));
    if (tx != MEMTX_OK) {
        /* No valid result word: fail the mailbox store, not another device. */
        pi32v2_fail(env, "invalid semihost request address");
    }
    uint32_t op = ldl_le_p(request);
    uint32_t a = ldl_le_p(request + 4);
    uint32_t b = ldl_le_p(request + 8);
    uint32_t c = ldl_le_p(request + 12);
    uint32_t slot = a - SEMI_FIRST_FILE;
    int fd = -1;
    if (slot < ARRAY_SIZE(semihost_files) && semihost_files[slot].used) {
        fd = semihost_files[slot].fd;
    }

    switch (op) {
    case SEMI_OPEN:
        if (!c) {
            result = semihost_open(m, a, b);
        }
        break;
    case SEMI_CLOSE:
        if (fd >= 0) {
            semihost_files[slot].used = false;
            bool closed = g_close(fd, NULL);
            if (closed) {
                result = 0;
            }
        }
        break;
    case SEMI_WRITE:
        if (a == 1) {
            result = semihost_transfer(m, -1, stdout, b, c);
        } else if (a == 2) {
            result = semihost_transfer(m, -1, stderr, b, c);
        }
        break;
    case SEMI_READ:
        if (fd >= 0) {
            result = semihost_transfer(m, fd, NULL, b, c);
        }
        break;
    case SEMI_SEEK:
        if (fd >= 0) {
            result = semihost_seek(fd, (int32_t)b, c);
        }
        break;
    case SEMI_GET_CMDLINE:
        if (!c) {
            result = semihost_cmdline(m, a, b);
        }
        break;
    case SEMI_EXIT:
        semihost_exit(env, a & 0xff);
        return;
    }
    stl_le_p(request, result);
    tx = address_space_write(&address_space_memory, address, MEMTXATTRS_UNSPECIFIED,
                             request, 4);
    if (tx != MEMTX_OK) {
        pi32v2_fail(env, "cannot write semihost result");
    }
}
