@ Modern left response, preserving stock full tilt and vector direction.
@ r4 = native control object; +4 left index0..3 (100/50/75/150%).
@ Scratch r0/r1,s2-s7,flags; caller saves all of these.
.syntax unified
.arch armv6k
.fpu vfp
.arm
.ifdef MENU_PAYLOAD
.section .text.sled1, "ax", %progbits
.else
.section .text, "ax", %progbits
.endif
.global modern_movement
.type modern_movement, %function
modern_movement:
    ldrb r0, [r4, #4]
    cmp r0, #4
    movge r0, #0
    cmp r0, #0
    bxeq lr                    @ 100% is the byte-identical native response
    ldr r1, =movement_gains
    add r0, r1, r0, lsl #2
    vldr s5, [r0]
    vldr s6, [r1]              @ 1.0
    vldr s2, [r4, #8]
    vldr s3, [r4, #12]
    vmul.f32 s4, s2, s2
    vmla.f32 s4, s3, s3
    vsqrt.f32 s4, s4
    vcmp.f32 s4, s6
    vmrs APSR_nzcv, fpscr
    bxge lr                    @ no overshoot or diagonal maximum-speed change
    vsub.f32 s7, s5, s6
    vmla.f32 s6, s7, s4
    vdiv.f32 s5, s5, s6
    vmul.f32 s2, s2, s5
    vmul.f32 s3, s3, s5
    vstr s2, [r4, #8]
    vstr s3, [r4, #12]
    bx lr
.size modern_movement, . - modern_movement
.ltorg
.ifdef MENU_PAYLOAD
.section .rodata.menu, "a", %progbits
.endif
.balign 4
movement_gains:
    .float 1.0, 0.5, 0.75, 1.5
