@ Bounded USA Rev 1 Type C look/aim request substitution. Native gains/timing stay stock.
.syntax unified
.arch armv6k
.fpu vfp
.arm
.section .text, "ax", %progbits
.global _start
.type _start, %function

_start:
    stmdb sp!, {r0-r12, lr}
    mrs   r0, apsr
    vmrs  r1, fpscr
    stmdb sp!, {r0, r1}          @ APSR + FPSCR
    vpush {d1}                  @ scratch s2/s3; 72 bytes total, calls 8-byte aligned
    ldrb  r0, [r4, #5]
    cmp   r0, #2
    bne   finish                @ Type C only, including provider initialization
    mov   r5, r4                @ retain object across timestamp scratch loads
    ldr   r7, =0x0092DA00         @ status, service, memory, event, mapped address
    ldr   r0, [r7]
    cmp   r0, #1
    beq   sample
    cmp   r0, #0
    bne   finish
    mvn   r0, #0
    str   r0, [r7]               @ fail closed; no per-frame retry
    bl    init_irrst
    cmp   r0, #0
    bne   finish
    mov   r0, #1
    str   r0, [r7]

sample:
    ldr   r0, [r7, #16]
    cmp   r0, #0
    beq   finish
    ldmia r0, {r1-r4}            @ current and previous 64-bit ticks
    orr   r1, r1, r2
    orr   r1, r1, r3
    orrs  r1, r1, r4
    beq   finish
    ldr   r1, [r0, #16]
    cmp   r1, #7
    bhi   finish
    add   r6, r0, r1, lsl #4    @ both axes use this one selected ring entry
    ldr   r8, [sp, #16]         @ original r0: X inversion bit1, Y inversion bit0

sample_x:
    ldrsh r0, [r6, #0x24]
    cmp   r0, #0
    beq   sample_y              @ centered X preserves separate stock X fields
    add   r1, r0, #156
    cmp   r1, #312
    bhi   sample_y              @ invalid X must not discard valid Y
    mov   r1, #210
    mul   r0, r1, r0
    tst   r8, #2
    rsbne r0, r0, #0
    vmov  s2, r0
    vcvt.f32.s32 s2, s2
    vmul.f32 s2, s2, s16        @ original native normalization 0x38000100
    vstr  s2, [r5, #0x10]       @ rotation X
    vstr  s2, [r5, #0x18]       @ aim X, before native aim gain/ramp

sample_y:
    ldrsh r0, [r6, #0x26]
    cmp   r0, #0
    beq   finish                @ centered Y preserves separate stock Y fields
    add   r1, r0, #156
    cmp   r1, #312
    bhi   finish
    mov   r1, #210
    mul   r0, r1, r0
    tst   r8, #1
    rsbne r0, r0, #0
    vmov  s2, r0
    vcvt.f32.s32 s2, s2
    vmul.f32 s2, s2, s16
    vstr  s2, [r5, #0x14]       @ rotation Y
    vstr  s2, [r5, #0x1C]       @ aim Y, before native aim gain/ramp

finish:
    vpop  {d1}
    ldmia sp!, {r0, r1}
    vmsr  fpscr, r1
    msr   APSR_nzcvq, r0
    ldmia sp!, {r0-r12, lr}
    vldr  s0, [r4, #24]          @ replay displaced instruction after restoration
    b     resume_site
.size _start, . - _start

.type init_irrst, %function
init_irrst:
    stmdb sp!, {r4-r10, lr}
    sub   sp, sp, #32            @ saved IPC[0..5], scratch handle, padding
    mrc   p15, 0, r6, c13, c0, 3
    add   r6, r6, #0x80
    ldmia r6, {r0-r5}
    stmia sp, {r0-r5}
    mov   r8, #0                 @ Initialize has not succeeded
    mov   r10, #1                @ pessimistic return value
    mov   r0, #0
    str   r0, [sp, #24]
    add   r0, sp, #24            @ helper writes even on negative service Result
    adr   r1, service_name
    mov   r2, #6
    mov   r3, #1
    bl    get_service_handle
    cmp   r0, #0
    bmi   init_failed
    ldr   r0, [sp, #24]
    str   r0, [r7, #4]           @ transfer ownership only after success

    mov   r0, #0x00010000
    bl    send_command
    bmi   init_failed
    ldr   r0, [r6, #12]
    str   r0, [r7, #8]
    ldr   r0, [r6, #16]
    str   r0, [r7, #12]

    mov   r0, #10
    str   r0, [r6, #4]
    mov   r0, #0
    str   r0, [r6, #8]
    ldr   r0, =0x00020080
    bl    send_command
    bmi   init_failed
    mov   r8, #1

    ldr   r9, =0x13FFE000
    mov   r2, r9
    svc   #0x02                 @ r0 Result; r1 base; r2 size; r4 memory state
    cmp   r0, #0
    bmi   init_failed
    cmp   r4, #0                @ require a free region
    bne   init_failed
    cmp   r1, r9
    bhi   init_failed
    adds  r1, r1, r2            @ reject wrapped region end
    bcs   init_failed
    add   r0, r9, #0x1000
    cmp   r1, r0
    blo   init_failed
    ldr   r0, [r7, #8]
    mov   r1, r9
    mov   r2, #1                @ read-only
    mov   r3, #0x10000000        @ other permission: don't care
    svc   #0x1F
    cmp   r0, #0
    bmi   init_failed
    str   r9, [r7, #16]         @ publish mapping only after successful map
    mov   r10, #0
    b     restore_ipc

init_failed:
    cmp   r8, #0
    beq   close_handles
    mov   r0, #0x00030000        @ undo Initialize's scheduled update callback
    bl    send_command          @ checks transport and IPC Result
    movmi r10, #2               @ shutdown failure still fails closed
close_handles:
    mov   r8, #4
close_next:
    ldr   r0, [r7, r8]
    cmp   r0, #0
    beq   close_advance
    svc   #0x23
    mov   r0, #0
    str   r0, [r7, r8]
close_advance:
    add   r8, r8, #4
    cmp   r8, #16
    bne   close_next
restore_ipc:
    ldmia sp, {r0-r5}
    stmia r6, {r0-r5}
    mov   r0, r10
    add   sp, sp, #32
    ldmia sp!, {r4-r10, pc}
.size init_irrst, . - init_irrst

@ r0 command header; r6 IPC; r7 owned state. Return Result and its sign flags.
.type send_command, %function
send_command:
    str   r0, [r6]
    ldr   r0, [r7, #4]
    svc   #0x32
    cmp   r0, #0
    ldrge r0, [r6, #4]
    cmp   r0, #0
    bx    lr
.size send_command, . - send_command

@ Success retains the mapping/handles for this bounded spike. Process teardown
@ owns final unmapping; there is deliberately no speculative title-shutdown hook.
.balign 4
service_name:
    .ascii "ir:rst\0\0"
.ltorg
