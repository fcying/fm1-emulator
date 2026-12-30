// SPDX-License-Identifier: GPL-2.0-or-later
// Single-threaded pi32v2 startup and semihosted C runtime.
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    HOST_OPEN = 1, HOST_CLOSE = 2, HOST_WRITE = 5, HOST_READ = 6,
    HOST_SEEK = 10, HOST_CMDLINE = 0x15, HOST_EXIT = 0x20,
    MAX_TRANSFER = 1024 * 1024,
};

static int host_call(uint32_t op, uint32_t a, uint32_t b, uint32_t c)
{
    volatile uint32_t request[4] = { op, a, b, c };

    /* The MMIO store synchronously consumes the request and can also
       read or modify memory reached through its pointer arguments. */
    __asm__ volatile ("" ::: "memory");
    *(volatile uint32_t *)0x04b00004 = (uintptr_t)request;
    __asm__ volatile ("" ::: "memory");
    return (int32_t)request[0];
}

/* Live blocks are linked in address order. Free space is implicit, so
   unlinking a block merges both adjacent gaps and needs no allocation. */
extern unsigned char __heap_start[], __heap_end[];

typedef struct __attribute__((aligned(16))) block {
    struct block *prev, *next;
    size_t size;
} Block;

static Block *first;

static uintptr_t limit(Block *next)
{
    if (next) {
        return (uintptr_t)next;
    }
    return (uintptr_t)__heap_end;
}

void *malloc(size_t size)
{
    uintptr_t addr = (uintptr_t)__heap_start;
    Block *prev = NULL, *next = first;

    if (!size || size > (uintptr_t)__heap_end - addr) {
        return NULL;
    }
    while (limit(next) - addr < sizeof(Block) + size) {
        if (!next) {
            return NULL;
        }
        addr = (uintptr_t)(next + 1) + ((next->size + 15u) & ~15u);
        prev = next;
        next = next->next;
    }
    Block *block = (Block *)addr;
    block->size = size;
    block->prev = prev;
    block->next = next;
    if (prev) {
        prev->next = block;
    } else {
        first = block;
    }
    if (next) {
        next->prev = block;
    }
    return block + 1;
}

void free(void *ptr)
{
    if (!ptr) {
        return;
    }
    Block *block = (Block *)ptr - 1;
    if (block->prev) {
        block->prev->next = block->next;
    } else {
        first = block->next;
    }
    if (block->next) {
        block->next->prev = block->prev;
    }
}

void *realloc(void *ptr, size_t size)
{
    if (!ptr) {
        return malloc(size);
    }
    if (!size) {
        free(ptr);
        return NULL;
    }
    Block *block = (Block *)ptr - 1;
    if (size <= limit(block->next) - (uintptr_t)ptr) {
        block->size = size;
        return ptr;
    }
    void *new_ptr = malloc(size);
    if (new_ptr) {
        memcpy(new_ptr, ptr, block->size);
        free(ptr);
    }
    return new_ptr;
}

void *calloc(size_t count, size_t size)
{
    if (!size || count > SIZE_MAX / size) {
        return NULL;
    }
    void *ptr = malloc(count * size);
    if (ptr) {
        memset(ptr, 0, count * size);
    }
    return ptr;
}

/* Use the vendor's actual FILE layout and its standard-stream macros.
   The host has two output streams but no interactive input. */
static struct _reent state;
struct _reent *_impure_ptr = &state;
struct _reent *const _global_impure_ptr = &state;

static void init_stdio(void)
{
    _REENT_INIT_PTR(&state);
    state.__sdidinit = 1;
    stdin->_flags = __SRD | __SEOF;
    stdout->_flags = stderr->_flags = __SWR | __SNBF;
    stdout->_file = 1;
    stderr->_file = 2;
}

FILE *fopen(const char *path, const char *mode)
{
    if (strcmp(mode, "r") && strcmp(mode, "rb")) {
        return NULL;
    }
    int fd = host_call(HOST_OPEN, (uintptr_t)path, strlen(path), 0);
    if (fd < 0) {
        return NULL;
    }
    FILE *fp = malloc(sizeof(*fp) + BUFSIZ);
    if (!fp) {
        host_call(HOST_CLOSE, fd, 0, 0);
        return NULL;
    }
    memset(fp, 0, sizeof(*fp));
    fp->_flags = __SRD;
    fp->_file = fd;
    fp->_bf._base = (unsigned char *)(fp + 1);
    fp->_bf._size = BUFSIZ;
    return fp;
}

int fclose(FILE *fp)
{
    if (fp == stdin || fp == stdout || fp == stderr) {
        fp->_flags = 0;
        return 0;
    }
    int rc = host_call(HOST_CLOSE, fp->_file, 0, 0);
    free(fp);
    if (rc < 0) {
        return EOF;
    }
    return 0;
}

/* Newlib also exposes these as macros which test the same bits. */
int (feof)(FILE *fp)
{
    return (fp->_flags & __SEOF) != 0;
}

int (ferror)(FILE *fp)
{
    return (fp->_flags & __SERR) != 0;
}

int fseek(FILE *fp, long offset, int whence)
{
    /* The host position is ahead of the visible position by _r bytes. */
    if (whence == SEEK_CUR) {
        if (offset < INT32_MIN + fp->_r) {
            fp->_flags |= __SERR;
            return -1;
        }
        offset -= fp->_r;
    }
    int result = host_call(HOST_SEEK, fp->_file, offset, whence);
    if (result < 0) {
        fp->_flags |= __SERR;
        return -1;
    }
    fp->_r = 0;
    fp->_flags &= ~__SEOF;
    return 0;
}

long ftell(FILE *fp)
{
    int pos = host_call(HOST_SEEK, fp->_file, 0, SEEK_CUR);
    if (pos < 0) {
        fp->_flags |= __SERR;
        return -1;
    }
    return pos - fp->_r;
}

int fflush(FILE *fp)
{
    /* All output is synchronous, including fflush(NULL). */
    if (fp && fp->_r) {
        return fseek(fp, 0, SEEK_CUR);
    }
    return 0;
}

static int read_bytes(FILE *fp, unsigned char *dst, size_t count)
{
    if (!(fp->_flags & __SRD)) {
        fp->_flags |= __SERR;
        return 0;
    }
    if (feof(fp)) {
        return 0;
    }
    if (count > MAX_TRANSFER) {
        count = MAX_TRANSFER;
    }
    int n = host_call(HOST_READ, fp->_file, (uintptr_t)dst, count);
    if (n < 0) {
        fp->_flags |= __SERR;
        return 0;
    }
    if (!n) {
        fp->_flags |= __SEOF;
    }
    return n;
}

static int refill(FILE *fp)
{
    fp->_p = fp->_bf._base;
    fp->_r = read_bytes(fp, fp->_p, BUFSIZ);
    return fp->_r;
}

size_t fread(void *buf, size_t size, size_t count, FILE *fp)
{
    if (!size || !count) {
        return 0;
    }
    if (count > SIZE_MAX / size) {
        fp->_flags |= __SERR;
        return 0;
    }
    unsigned char *dst = buf;
    size_t left = size * count;
    while (left) {
        size_t n;
        if (fp->_r) {
            n = fp->_r;
            if (n > left) {
                n = left;
            }
            memcpy(dst, fp->_p, n);
            fp->_p += n;
            fp->_r -= n;
        } else if (left >= BUFSIZ) {
            n = read_bytes(fp, dst, left);
            if (!n) {
                break;
            }
        } else {
            int filled = refill(fp);
            if (!filled) {
                break;
            }
            continue;
        }
        dst += n;
        left -= n;
    }
    return (size * count - left) / size;
}

/* getc() in the vendor header pre-decrements _r before calling here. */
int __srget_r(struct _reent *reent, FILE *fp)
{
    (void)reent;
    int filled = refill(fp);
    if (!filled) {
        return EOF;
    }
    --fp->_r;
    return *fp->_p++;
}

int fgetc(FILE *fp)
{
    return getc(fp);
}

char *fgets(char *buf, int capacity, FILE *fp)
{
    if (capacity <= 0) {
        return NULL;
    }
    int i = 0;
    while (i < capacity - 1) {
        int ch = fgetc(fp);
        if (ch == EOF) {
            if (!i || ferror(fp)) {
                return NULL;
            }
            break;
        }
        buf[i++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    buf[i] = '\0';
    return buf;
}

size_t fwrite(const void *buf, size_t size, size_t count, FILE *fp)
{
    if (!size || !count) {
        return 0;
    }
    if (!(fp->_flags & __SWR) || count > SIZE_MAX / size) {
        fp->_flags |= __SERR;
        return 0;
    }
    const unsigned char *src = buf;
    size_t left = size * count;
    while (left) {
        size_t chunk = left;
        if (chunk > MAX_TRANSFER) {
            chunk = MAX_TRANSFER;
        }
        int n = host_call(HOST_WRITE, fp->_file, (uintptr_t)src, chunk);
        if (n <= 0) {
            fp->_flags |= __SERR;
            break;
        }
        src += n;
        left -= n;
    }
    return (size * count - left) / size;
}

int fputc(int ch, FILE *fp)
{
    unsigned char byte = ch;
    size_t written = fwrite(&byte, 1, 1, fp);
    if (!written) {
        return EOF;
    }
    return byte;
}

int __swbuf_r(struct _reent *reent, int ch, FILE *fp)
{
    (void)reent;
    fp->_w = 0; /* Undo the putc() macro's pre-decrement. */
    return fputc(ch, fp);
}

int putchar(int ch)
{
    return fputc(ch, stdout);
}

int fputs(const char *s, FILE *fp)
{
    size_t len = strlen(s);
    size_t written = fwrite(s, 1, len, fp);
    if (written != len) {
        return EOF;
    }
    return 0;
}

int puts(const char *s)
{
    int result = fputs(s, stdout);
    if (result == EOF) {
        return EOF;
    }
    return putchar('\n');
}

/* Batch each formatted call without keeping pending data across calls. */
typedef struct {
    FILE *fp;
    size_t used;
    int total;
    char buf[256];
} Output;

static void drain(Output *out)
{
    if (!out->used) {
        return;
    }
    size_t written = fwrite(out->buf, 1, out->used, out->fp);
    if (written != out->used) {
        out->total = -1;
    }
    out->used = 0;
}

static void emit(Output *out, const char *s, size_t len, char pad)
{
    if (out->total < 0 || len > (size_t)(INT32_MAX - out->total)) {
        out->total = -1;
        return;
    }
    out->total += len;
    if (s && len >= sizeof(out->buf)) {
        drain(out);
        if (out->total < 0) {
            return;
        }
        size_t written = fwrite(s, 1, len, out->fp);
        if (written != len) {
            out->total = -1;
        }
        return;
    }
    while (len) {
        size_t n = sizeof(out->buf) - out->used;
        if (n > len) {
            n = len;
        }
        if (s) {
            memcpy(out->buf + out->used, s, n);
            s += n;
        } else {
            memset(out->buf + out->used, pad, n);
        }
        out->used += n;
        len -= n;
        if (out->used == sizeof(out->buf)) {
            drain(out);
            if (out->total < 0) {
                return;
            }
        }
    }
}

static int decimal(const char **fmt)
{
    int value = 0;
    while (**fmt >= '0' && **fmt <= '9') {
        int digit = *(*fmt)++ - '0';
        if (value > (INT32_MAX - digit) / 10) {
            return -1;
        }
        value = value * 10 + digit;
    }
    return value;
}

int vfprintf(FILE *fp, const char *fmt, va_list ap)
{
    Output out;
    out.fp = fp;
    out.total = out.used = 0;
    while (*fmt && out.total >= 0) {
        if (*fmt != '%') {
            const char *literal = fmt;
            do {
                ++fmt;
            } while (*fmt && *fmt != '%');
            emit(&out, literal, fmt - literal, 0);
            continue;
        }
        ++fmt;
        int left = 0, zero = 0, alt = 0;
        char sign = 0;
        for (;; ++fmt) {
            if (*fmt == '-') {
                left = 1;
            } else if (*fmt == '0') {
                zero = 1;
            } else if (*fmt == '#') {
                alt = 1;
            } else if (*fmt == '+' || *fmt == ' ') {
                if (sign != '+') {
                    sign = *fmt;
                }
            } else {
                break;
            }
        }
        int width, precision = -1;
        if (*fmt == '*') {
            ++fmt;
            width = va_arg(ap, int);
            if (width < 0 && width != INT32_MIN) {
                left = 1;
                width = -width;
            }
        } else {
            width = decimal(&fmt);
        }
        if (width < 0) {
            return -1;
        }
        if (*fmt == '.') {
            ++fmt;
            if (*fmt == '*') {
                ++fmt;
                precision = va_arg(ap, int);
            } else {
                precision = decimal(&fmt);
                if (precision < 0) {
                    return -1;
                }
            }
        }
        enum { NORMAL, HH, H, L, LL, Z, T, J } length = NORMAL;
        if (*fmt == 'l' || *fmt == 'h') {
            char c = *fmt++;
            if (c == 'l') {
                length = L;
                if (*fmt == c) {
                    ++fmt;
                    length = LL;
                }
            } else {
                length = H;
                if (*fmt == c) {
                    ++fmt;
                    length = HH;
                }
            }
        } else if (*fmt == 'z') {
            ++fmt;
            length = Z;
        } else if (*fmt == 't') {
            ++fmt;
            length = T;
        } else if (*fmt == 'j') {
            ++fmt;
            length = J;
        }

        char spec = *fmt++;
        char digits[24], prefix[2];
        const char *text;
        size_t len, prefix_len = 0, zeros = 0;
        if (spec == 's') {
            text = va_arg(ap, const char *);
            if (!text) {
                text = "(null)";
            }
            if (precision < 0) {
                len = strlen(text);
            } else {
                len = 0;
                while (len < (size_t)precision && text[len]) {
                    ++len;
                }
            }
            zero = 0;
        } else if (spec == 'c' || spec == '%') {
            digits[0] = '%';
            if (spec == 'c') {
                digits[0] = va_arg(ap, int);
            }
            text = digits;
            len = 1;
            zero = 0;
        } else {
            unsigned base = 10;
            uint64_t value;
            if (spec == 'd' || spec == 'i') {
                int64_t v;
                switch (length) {
                case HH: v = (signed char)va_arg(ap, int); break;
                case H:  v = (short)va_arg(ap, int); break;
                case L:  v = va_arg(ap, long); break;
                case LL: v = va_arg(ap, long long); break;
                case Z: case T: v = va_arg(ap, ptrdiff_t); break;
                case J:  v = va_arg(ap, intmax_t); break;
                default: v = va_arg(ap, int); break;
                }
                value = (uint64_t)v;
                if (v < 0) {
                    sign = '-';
                    value = 0 - value;
                }
                if (sign) {
                    prefix[prefix_len++] = sign;
                }
            } else if (spec == 'p') {
                base = 16;
                value = (uintptr_t)va_arg(ap, void *);
                prefix[0] = '0';
                prefix[1] = 'x';
                prefix_len = 2;
            } else if (spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X') {
                if (spec == 'o') {
                    base = 8;
                } else if (spec != 'u') {
                    base = 16;
                }
                switch (length) {
                case HH: value = (unsigned char)va_arg(ap, int); break;
                case H:  value = (unsigned short)va_arg(ap, int); break;
                case L:  value = va_arg(ap, unsigned long); break;
                case LL: value = va_arg(ap, unsigned long long); break;
                case Z: case T: value = va_arg(ap, size_t); break;
                case J:  value = va_arg(ap, uintmax_t); break;
                default: value = va_arg(ap, unsigned); break;
                }
                if (alt && base == 16 && value) {
                    prefix[0] = '0';
                    prefix[1] = spec;
                    prefix_len = 2;
                }
            } else {
                /* Stop rather than guessing an unsupported argument type. */
                return -1;
            }
            const char *alphabet = "0123456789abcdef";
            if (spec == 'X') {
                alphabet = "0123456789ABCDEF";
            }
            char *p = digits + sizeof(digits);
            if (value || precision != 0 || spec == 'p') {
                /* Keep common conversions on the native 32-bit divider. */
                while (value > UINT32_MAX) {
                    *--p = alphabet[value % base];
                    value /= base;
                }
                uint32_t low = value;
                do {
                    *--p = alphabet[low % base];
                    low /= base;
                } while (low);
            }
            text = p;
            len = digits + sizeof(digits) - p;
            if (precision >= 0) {
                zero = 0;
                if ((size_t)precision > len) {
                    zeros = precision - len;
                }
            }
            if (alt && base == 8 && !zeros && (!len || *text != '0')) {
                zeros = 1;
            }
        }
        size_t used = prefix_len + zeros + len;
        size_t pad = 0;
        if ((size_t)width > used) {
            pad = width - used;
        }
        if (!left && !zero) {
            emit(&out, NULL, pad, ' ');
        }
        emit(&out, prefix, prefix_len, 0);
        if (zero && !left) {
            zeros += pad;
        }
        emit(&out, NULL, zeros, '0');
        emit(&out, text, len, 0);
        if (left) {
            emit(&out, NULL, pad, ' ');
        }
    }
    drain(&out);
    return out.total;
}

int fprintf(FILE *fp, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    int result = vfprintf(fp, fmt, args);
    va_end(args);
    return result;
}

int vprintf(const char *fmt, va_list args)
{
    return vfprintf(stdout, fmt, args);
}

int printf(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    int result = vprintf(fmt, args);
    va_end(args);
    return result;
}

void exit(int status)
{
    host_call(HOST_EXIT, status, 0, 0);
    for (;;) {
        __asm__ volatile ("nop");
    }
}

static int space(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* Split in place, preserving empty quoted arguments. No shell expansion. */
static int split_args(char *line, char **argv)
{
    char *dst = line;
    int argc = 0;
    while (*line) {
        if (space(*line)) {
            ++line;
            continue;
        }
        argv[argc++] = dst;
        char quote = 0;
        while (*line) {
            char c = *line++;
            if (!quote && space(c)) {
                break;
            }
            if (c == quote) {
                quote = 0;
            } else if (!quote && (c == '\'' || c == '"')) {
                quote = c;
            } else if (c == '\\' && quote != '\'' && *line) {
                *dst++ = *line++;
            } else {
                *dst++ = c;
            }
        }
        if (quote) {
            return -1;
        }
        *dst++ = '\0';
    }
    argv[argc] = NULL;
    return argc;
}

extern const uint32_t __data_load[];
extern uint32_t __data_start[], __data_end[], __bss_start[], __bss_end[];
extern int main(int argc, char **argv);

void guest_start(void)
{
    /* Both SRAM sections have word-aligned starts and padded ends. */
    const uint32_t *src = __data_load;
    for (uintptr_t p = (uintptr_t)__data_start; p < (uintptr_t)__data_end; p += 4) {
        *(volatile uint32_t *)p = *src++;
    }
    for (uintptr_t p = (uintptr_t)__bss_start; p < (uintptr_t)__bss_end; p += 4) {
        *(volatile uint32_t *)p = 0;
    }
    __asm__ volatile ("" ::: "memory");
    init_stdio();

    static char line[4096];
    int n = host_call(HOST_CMDLINE, (uintptr_t)line, sizeof(line), 0);
    if (n < 0) {
        exit(EXIT_FAILURE);
    }
    /* Each argument after the first needs at least a separator and a byte. */
    char **argv = malloc((n / 2 + 2) * sizeof(*argv));
    if (!argv) {
        exit(EXIT_FAILURE);
    }
    int argc = split_args(line, argv);
    if (argc < 0) {
        fputs("Unterminated quote in guest command line\n", stderr);
        exit(EXIT_FAILURE);
    }
    exit(main(argc, argv));
}
