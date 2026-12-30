.section .entry,"ax"
.global _start
_start:
    sp = 0x01c7b000
    call guest_start
