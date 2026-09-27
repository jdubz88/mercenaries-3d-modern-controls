@ Staff-roll credit for MODERN Controls.
@
@ The credits scene builds its roll with an unrolled builder (0x4BD594) that
@ stores a script of signed u16 entries: message IDs, or opcodes -11 header,
@ -12 name lines, -2/-3/-4 gaps, -21 n image, -5 end. This replaces the
@ builder's last 21 words (VA 0x4BF398-0x4BF3E8), from the message-1375
@ entry on, with an equivalent tail that adds the mod credit after the
@ Director card and then emits the stock CAPCOM logo and end. Everything the
@ builder wrote before this point is untouched. Entry state: r0 = slot of the
@ 1375 entry, r1 = script base, r4 = -12, r5 = -3, r7 = -11 (set earlier by the
@ builder). The only caller (0x4BFBA4) ignores r0-r3 on return.
@
@ Message IDs 1393-1394 are the appended strings in tools/build_menu_messages.py
@ (staff_roll_header, staff_roll_name). Layout confirmed in game on 2026-09-26.
.syntax unified
.arch armv6k
.arm
.text
.global staff_roll_tail
staff_roll_tail:                 @ VA 0x4BF398
    ldr   r2, [pc, #0x12c]       @ message 1375 (literal 0x4BF4CC, stock word)
    add   r3, r1, r0, lsl #1     @ stock word
    strh  r2, [r3], #2
    strh  r5, [r3], #2           @ -3
    strh  r7, [r3], #2           @ -11 header
    mov   r2, #0x570
    orr   r2, r2, #1             @ 1393 "Modern Controls Mod"
    strh  r2, [r3], #2
    strh  r4, [r3], #2           @ -12 name
    add   r2, r2, #1             @ 1394 "Joshua Westad"
    strh  r2, [r3], #2
    mvn   r2, #3                 @ -4
    strh  r2, [r3], #2
    mvn   r2, #20                @ -21 image
    strh  r2, [r3], #2
    mov   r2, #9                 @ 9 = CAPCOM logo
    strh  r2, [r3], #2
    mvn   r2, #4                 @ -5 end
    strh  r2, [r3]
    pop   {r4, r5, r6, r7, r8, r9}
    bx    lr
