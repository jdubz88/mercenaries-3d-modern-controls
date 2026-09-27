@ Modern-only dual stick input with native ADS gain and configurable look response.
.set MENU_PAYLOAD, 1
.syntax unified
.arch armv6k
.fpu vfp
.arm
.section .text.main, "ax", %progbits
.global _start
.type _start, %function

_start:
    stmdb sp!, {r0-r12, lr}
    mrs   r0, apsr
    vmrs  r1, fpscr
    stmdb sp!, {r0, r1}          @ APSR + FPSCR
    vpush {d1-d3}                  @ scratch s2-s7; 88 bytes total, calls 8-byte aligned
    ldrb  r0, [r4, #7]
    cmp   r0, #3
    bne   finish                @ Modern only, leaving native A/B/C unchanged
    bl    modern_movement      @ response works even if IR provider is unavailable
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
    ldrb  r0, [r5, #6]
    cmp   r0, #4
    movhi r0, #2
    ldr   r1, =0x008B62B0       @ same five gains used by native ADS below our hook
    add   r0, r1, r0, lsl #2
    vldr  s3, [r0]
    add   r6, r6, #0x24
    mov   r9, r5
    mov   r10, #2

sample_axis:
    ldrsh r0, [r6], #2          @ both axes from the same selected ring entry
    cmp   r0, #0
    beq   next_axis
    add   r1, r0, #156
    cmp   r1, #312
    bhi   next_axis            @ reject one invalid axis independently
    mov   r1, #210
    mul   r0, r1, r0
    vmov  s2, r0
    vcvt.f32.s32 s2, s2
    vmul.f32 s2, s2, s16
    vstr  s2, [r9, #0x18]       @ native ADS applies its selected gain once later
    vmul.f32 s2, s2, s3
    vstr  s2, [r9, #0x10]       @ free look uses the same selected gain
next_axis:
    add   r9, r9, #4
    subs  r10, r10, #1
    bne   sample_axis

finish:
    vpop  {d1-d3}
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

.section .text.main, "ax", %progbits


.balign 4
.global modern_action_held
.type modern_action_held, %function
modern_action_held:
    ldr   r0, [r1, #0x8C]       @ native held level for sustained stock actions
.size modern_action_held, . - modern_action_held

.type modern_action_common, %function
modern_action_common:
    ldr   r1, [r1, #0x8C]
    tst   r1, #0x100            @ L / LT ready owns face A
    moveq r2, #0x2200           @ R / RT fire or guest A
    movne r2, #0x200            @ R / RT only while aiming
    b     modern_mask_bool
.size modern_action_common, . - modern_action_common

@ Slot-index entries (r1 = player slot). All three BEQ sites arrive with Z=1
@ and native r2 == 0. MOVS leaves Z=0 so only the weapon entries take the
@ held-L veto; MOV (heal) keeps the BEQ's Z=1 and skips it.
.type modern_slot_pressed, %function
modern_slot_pressed:
    ldr   r0, =0x008BE7D8       @ none of these four touch flags
    add   r1, r1, r1, lsl #3
    ldr   r0, [r0]
    add   r1, r0, r1, lsl #4
    ldrne r0, [r1, #0x8C]       @ weapon entries only (Z=0)
    tstne r0, #0x100            @ L / LT held: D-up/D-down stay native scope zoom
    movne r2, #0
.size modern_slot_pressed, . - modern_slot_pressed

.type modern_face_pressed, %function
modern_face_pressed:
    ldr   r0, [r1, #0x94]
.size modern_face_pressed, . - modern_face_pressed

.type modern_mask_bool, %function
modern_mask_bool:
    ands  r0, r0, r2
    movne r0, #1
    bx    lr
.size modern_mask_bool, . - modern_mask_bool

.type modern_released, %function
modern_released:
    ldr   r0, [r1, #0x98]
    b     modern_mask_bool
.size modern_released, . - modern_released
.ltorg

@ Resolve the native contextual-action token after its existing token/slot/manager
@ guards. The caller has an active {r4-r6,lr} frame: tail to its POP, never BX LR.
.global modern_context_action
.type modern_context_action, %function
modern_context_action:
    rsb   r2, r1, r1, lsl #4
    add   r2, r0, r2, lsl #3
    ldrb  r2, [r2, #0x147]
    cmp   r2, #3
    bne   native_context_resume @ continue stock BL with r0/r1 unchanged
    add   r2, r1, r1, lsl #3
    add   r2, r0, r2, lsl #4
    ldr   r2, [r2, #0x8C]
    tst   r2, #0x100
    ldrne r2, [sp, #12]        @ original caller LR in native {r4-r6,lr} frame
    tstne r2, #0x4000          @ pinned 13-call inventory: clear = UI; set = input
    moveq r0, #0x2000          @ return an input mask; native caller owns edges
    mvnne r0, #0               @ impossible full mask; zero would accept held input
    b     native_context_pop    @ original POP owns frame restoration
.size modern_context_action, . - modern_context_action

.global modern_reload_with_touch
.type modern_reload_with_touch, %function
modern_reload_with_touch:
    cmp r0, #0
    bne native_reload_result
    mov r2, #0x8000             @ guest Y / physical Xbox X only
    b modern_face_pressed
.size modern_reload_with_touch, . - modern_reload_with_touch

@ ---------------------------------------------------------------------------
@ MODERN ZL/ZR behave exactly like L/R (aim/fire with Azahar's default Auto Map,
@ which binds the triggers to ZL/ZR). The equivalence oracle is
@ tests/test_menu_triggers.py.
@ BL from 0x473EC0 inside the HID->game remapper 0x473DEC; it replaces that
@ site's `bl 0x329A98` and tail-calls it. r5 is the remapper's finished game
@ mask; it is stored at 0x473FAC before held/pressed/released/changed are
@ derived, so OR-ing here gives L/R edges, not synthetic presses. r0-r2 are the
@ callee's live arguments and pass through; r3/r12/flags are dead here (the
@ callee writes r3 before reading it; r12 and flags are rewritten natively
@ before any read). No stack, no VFP, no stores.
.section .text.main, "ax", %progbits
.balign 4
.global modern_trigger_buttons
.type modern_trigger_buttons, %function
modern_trigger_buttons:
    ldr   r12, =0x0092DA00      @ IR owned state (published by the analog hook)
    ldrb  r3, [r6, #0x147]       @ r6 = manager; slot-0 raw scheme (+0x140+7)
    ldr   r12, [r12, #16]        @ ir:rst mapping; 0 until init succeeded
    teq   r3, #3
    movne r12, #0                @ A/B/C: never touch the ring
    cmp   r12, #1                @ HS only for MODERN with a live mapping
    ldrhs r3, [r12, #16]         @ ring index 0..7 (emulator-owned, mapped RO)
    andhs r3, r3, #7
    addhs r12, r12, r3, lsl #4
    ldrhs r3, [r12, #0x18]       @ entries[index].current_state
    andhs r3, r3, #0xC000        @ ZL bit 14, ZR bit 15
    orrhs r5, r5, r3, lsr #6     @ -> game L 0x100, R 0x200 (same order)
    b     native_axis_normalize  @ original callee; LR = 0x473EC4
.size modern_trigger_buttons, . - modern_trigger_buttons
.ltorg

@ Relocated one/two-instruction entry stubs (freed .text.main space).
.section .text.zlr1, "ax", %progbits
.global modern_action_pressed
.type modern_action_pressed, %function
modern_action_pressed:
    ldr   r0, [r1, #0x94]
    b     modern_action_common
.size modern_action_pressed, . - modern_action_pressed

.section .text.zlr2, "ax", %progbits
.global modern_quick_turn
.type modern_quick_turn, %function
modern_quick_turn:
    mov   r2, #0x4000
    b     modern_face_pressed
.size modern_quick_turn, . - modern_quick_turn

.section .text.zlr3, "ax", %progbits
.global modern_weapon_prev
.type modern_weapon_prev, %function
modern_weapon_prev:
    movs  r2, #0x10
    b     modern_slot_pressed
.size modern_weapon_prev, . - modern_weapon_prev

.section .text.zlr4, "ax", %progbits
.global modern_heal
.type modern_heal, %function
modern_heal:
    mov   r2, #0x1000           @ flags untouched: BEQ's Z=1 skips the L veto
    b     modern_slot_pressed
.size modern_heal, . - modern_heal

.section .text.zlr5, "ax", %progbits
.global modern_comeon_released
.type modern_comeon_released, %function
modern_comeon_released:
    mov   r1, r0
    mov   r2, #0x20
    b     modern_released
.size modern_comeon_released, . - modern_comeon_released

.section .text.zlr6, "ax", %progbits
.global modern_taunt_released
.type modern_taunt_released, %function
modern_taunt_released:
    mov   r2, #0x80
    b     modern_released
.size modern_taunt_released, . - modern_taunt_released

.section .text.zlr7, "ax", %progbits
.global modern_weapon_next
.type modern_weapon_next, %function
modern_weapon_next:
    movs  r2, #0x40
    b     modern_slot_pressed
.size modern_weapon_next, . - modern_weapon_next

.section .text.sled2, "ax", %progbits
@ These replace native face-direction loads only in the Type C input path.
@ r2 is dead after each displaced input load; following TST replaces flags.
.global modern_direction_r2
.type modern_direction_r2, %function
modern_direction_r2:
    ldrb r2, [r4, #7]
    cmp r2, #3
    ldrne r2, [r1, #0x8C]
    moveq r2, #0
    bx lr
.size modern_direction_r2, . - modern_direction_r2
.global modern_direction_r1
.type modern_direction_r1, %function
modern_direction_r1:
    ldrb r2, [r4, #7]
    cmp r2, #3
    ldrne r1, [r1, #0x8C]
    moveq r1, #0
    bx lr
.size modern_direction_r1, . - modern_direction_r1

.include "movement_response.S"
.include "menu_state.S"

@ Gameplay helper parked in sled3's spare 8 bytes, after menu_type_set.
.section .text.sled3, "ax", %progbits
.balign 4
.global modern_taunt_arm
.type modern_taunt_arm, %function
modern_taunt_arm:
    mov   r2, #0x80             @ D-left press arms native taunt (actor+0xF4B)
    b     modern_face_pressed
.size modern_taunt_arm, . - modern_taunt_arm
