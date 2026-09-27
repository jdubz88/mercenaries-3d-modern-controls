@ USA Rev1 menu state. Raw A/B/C/Modern is controlobject+7; native +5 maps
@ Modern to Type C. Field-reflection and constructor both skip alignment byte7.
@ All addresses/site guards are pinned in menu-sites.json. Message IDs follow
@ tools/build_menu_messages.py DEFAULT_APPENDED order (tests cross-check them).
.syntax unified
.arch armv6k
.arm

.section .text.sled3, "ax", %progbits
.balign 4
.global menu_type_set
.type menu_type_set, %function
menu_type_set:
    rsb   r1, r1, r1, lsl #4
    add   r0, r0, #0x140
    add   r0, r0, r1, lsl #3
    cmp   r2, #3
    movhi r2, #3
    strb  r2, [r0, #7]
    movhs r2, #2              @ CMP flags survive MOVHI/STRB
    strb  r2, [r0, #5]
    bx    lr
.size menu_type_set, . - menu_type_set

@ ONLY the two menu/save getter calls use this. Gameplay keeps native getter.
.section .text.sled5, "ax", %progbits
.balign 4
.global menu_type_get
.type menu_type_get, %function
menu_type_get:
    rsb   r1, r1, r1, lsl #4
    add   r0, r0, r1, lsl #3
    ldrb  r0, [r0, #0x147]
    cmp   r0, #3
    movhi r0, #3
    bx    lr
.size menu_type_get, . - menu_type_get

.section .text.sled4, "ax", %progbits
.balign 4
.global menu_input_init
.type menu_input_init, %function
menu_input_init:
    strb  r1, [r0, #5]       @ native initializer already has r1=2
    mov   r2, #3
    strb  r2, [r0, #7]
    bx    lr
.size menu_input_init, . - menu_input_init

@ r1 is the compact config at saveobject+20D5. Native serialization owns12
@ bytes; +12..14 are alignment padding before the native word at+15.
@ The three-byte MC/version1 marker is written only through the native save.
.global menu_save_write
.type menu_save_write, %function
menu_save_write:
    mov   r2, #0x4D
    strb  r2, [r1, #12]
    mov   r2, #0x43
    strb  r2, [r1, #13]
    mov   r2, #1
    strb  r2, [r1, #14]
    b     native_config_write
.size menu_save_write, . - menu_save_write

.section .text.sled2, "ax", %progbits
.balign 4
.global menu_save_read
.type menu_save_read, %function
menu_save_read:
    ldrb  r2, [r1, #12]
    cmp   r2, #0x4D
    ldrbeq r2, [r1, #13]
    cmpeq r2, #0x43
    ldrbeq r2, [r1, #14]
    cmpeq r2, #1
    beq   menu_save_sanitize
    @ First installation: default both existing player slots to Modern and
    @ neutral sensitivity; preserve view/audio/other saved options exactly.
    mov   r2, #0
    strb  r2, [r1]
    strb  r2, [r1, #4]
    mov   r2, #2
    strb  r2, [r1, #1]
    strb  r2, [r1, #5]
    mov   r2, #3
    strb  r2, [r1, #3]
    strb  r2, [r1, #7]
    b     native_config_read
menu_save_sanitize:
    mov   r3, #0
menu_save_slot:
    add   r12, r1, r3, lsl #2
    ldrb  r2, [r12]
    cmp   r2, #3
    movhi r2, #0
    strbhi r2, [r12]
    ldrb  r2, [r12, #1]
    cmp   r2, #4
    movhi r2, #2
    strbhi r2, [r12, #1]
    add   r3, r3, #1
    cmp   r3, #2
    blo   menu_save_slot
    b     native_config_read
.size menu_save_read, . - menu_save_read

.section .text.sled1, "ax", %progbits
.balign 4
.global menu_left_value
.type menu_left_value, %function
menu_left_value:
    mov   r12, #1
    b     menu_value_common
.size menu_left_value, . - menu_left_value
.global menu_right_value
.type menu_right_value, %function
menu_right_value:
    mov   r12, #2
.size menu_right_value, . - menu_right_value

@ Native calls refresh values each frame but labels only on entry. Refresh
@ the matching label here too, so every Modern <-> A/B/C change is immediate.
menu_value_common:
    push  {r0, r1, r3, r4, r5, lr}
    mov   r4, r12
    ldrb  r5, [r0, #0x2C7]
    cmp   r5, #3
    mov   r3, #860
    addeq r3, r3, #516        @ 861/862 -> 1377/1378 in Modern
    add   r3, r3, r4
    mov   r2, #10
    bl    native_label_set
    ldm   sp, {r0, r1, r3}
    cmp   r5, #3
    bne   menu_value_done
    cmp   r4, #1
    ldrbeq r12, [r0, #0x2C5]
    ldrbne r12, [r0, #0x2C6]
    ldr   r3, =menu_percentage_ids
    addne r3, r3, #16
    ldr   r3, [r3, r12, lsl #2]
menu_value_done:
    mov   r2, #11
    add   sp, sp, #12
    pop   {r4, r5, lr}
    b     native_label_set
.size menu_value_common, . - menu_value_common
.ltorg

.section .text.sled2, "ax", %progbits
.balign 4
.global menu_initial_label
.type menu_initial_label, %function
menu_initial_label:
    ldrb  r12, [r0, #0x2C7]
    cmp   r12, #3
    addeq r3, r3, #516        @ 861/862 -> 1377/1378
    b     native_label_set
.size menu_initial_label, . - menu_initial_label

.section .text.sled6, "ax", %progbits
.balign 4
.global menu_row_help
.type menu_row_help, %function
menu_row_help:
    ldrb  r12, [r0, #0x2C7]
    cmp   r12, #3
    ldreq r12, [r0, #0x2BC]
    andeq r12, r12, #2        @ native row is bounded0..3
    cmpeq r12, #2
    addeq r3, r3, #500        @ 879/880 -> 1379/1380
    b     native_label_set
.size menu_row_help, . - menu_row_help

.section .text.sled6, "ax", %progbits
.balign 4
.global menu_scheme_change
.type menu_scheme_change, %function
menu_scheme_change:
    @ Row2 means inversion in A/B/C and LEFT STICK in Modern. Both guarded
    @ callers step +/-1 modulo4, so old != new. On a crossing, swap row2 with
    @ the other side's value parked in parameter padding +0xA (menu+0x2CA),
    @ so C->MODERN->A keeps inversion and MODERN->A->MODERN keeps LEFT STICK.
    @ r0/r1 are dead after both hooked stores; flags are rewritten there too.
    ldrb  r1, [r4, #0x2C7]
    strb  r0, [r4, #0x2C7]
    cmp   r0, #3
    cmpne r1, #3
    ldrbeq r0, [r4, #0x2C5]
    ldrbeq r1, [r4, #0x2CA]
    andeq r1, r1, #3          @ padding is cleared at copy-in; stay in range
    strbeq r1, [r4, #0x2C5]
    strbeq r0, [r4, #0x2CA]
    bx    lr
.size menu_scheme_change, . - menu_scheme_change

@ Menu copy-in (0x4BACE0, r4 = parameter block menu+0x2C0): store the raw
@ type as native code did and start the parked other-side value neutral.
.section .text.sled1, "ax", %progbits
.balign 4
.global menu_copy_type
.type menu_copy_type, %function
menu_copy_type:
    strb  r0, [r4, #7]
    mov   r1, #0
    strb  r1, [r4, #0xA]
    bx    lr
.size menu_copy_type, . - menu_copy_type

.section .rodata.menu, "a", %progbits
.balign 4
menu_percentage_ids:
    .word 1376, 1385, 1386, 1387  @ left 100/50/75/150%; native default index0
    .word 1381, 1382, 1376, 1383, 1384 @ right 60/80/100/120/140%; default index2
