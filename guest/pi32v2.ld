ENTRY(_start)
SECTIONS
{
    .text 0x02000120 : {
        KEEP(*(.entry))
        *(.text*)
        . = ALIGN(16);
        *(.rodata*) *(.srodata*)
        . = ALIGN(16);
    }

    /* The flat XIP image is .text followed immediately by the SRAM initializer. */
    .data 0x01c10000 : AT(ADDR(.text) + SIZEOF(.text)) {
        __data_start = .;
        *(.data*) *(.sdata*)
        BYTE(0)  /* Keep .data loadable even if LTO discarded all initializers. */
        . = ALIGN(16);
        __data_end = .;
    }
    __data_load = LOADADDR(.data);

    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss*) *(.sbss*) *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    /* Reserve at least 8 MiB of uninitialized bulk RAM. Larger inputs move
       the heap up, never the packet counter or the semihost mailbox. */
    .qemu_flash 0x04000000 (NOLOAD) : {
        __bulk_start = .;
        KEEP(*(.qemu_flash .qemu_flash.*))
        . = MAX(., __bulk_start + 0x00800000);
        . = ALIGN(16);
    }
    __heap_start = ADDR(.qemu_flash) + SIZEOF(.qemu_flash);
    __heap_end = 0x04b00000;

    ASSERT(_start == 0x02000120, "Incorrect guest entry PC")
    ASSERT(__data_load + SIZEOF(.data) <= 0x020fc000, "Guest exceeds XIP region")
    ASSERT(__bss_end <= 0x01c70000, "Guest exceeds SRAM below the stack")
    ASSERT(__heap_start < __heap_end, "Bulk storage leaves no heap")
}
