@ Modern Type C actions layered on the byte-identical earlier analog payload.
@ Branch hooks reach these leaf helpers only after the stock manager/type gates.
.include "right_stick_yaw.S"

.balign 4
.global modern_action_pressed
.type modern_action_pressed, %function
modern_action_pressed:
    ldr   r0, [r1, #0x94]       @ native pressed edges, not held buttons
    b     modern_action_common
.size modern_action_pressed, . - modern_action_pressed

.global modern_action_held
.type modern_action_held, %function
modern_action_held:
    ldr   r0, [r1, #0x8C]       @ native held level for sustained stock actions
.size modern_action_held, . - modern_action_held

.type modern_action_common, %function
modern_action_common:
    and   r2, r0, #0x200        @ R / RT remains valid, including during aim
    ldr   r1, [r1, #0x8C]
    tst   r1, #0x140            @ L ready or D-down emote modifier owns face A
    andeq r0, r0, #0x2000       @ guest A / physical Xbox A
    orreq r2, r2, r0
    cmp   r2, #0
    mov   r0, #0
    movne r0, #1
    bx    lr
.size modern_action_common, . - modern_action_common

.global modern_quick_turn
.type modern_quick_turn, %function
modern_quick_turn:
    mov   r2, #0x4000           @ guest B / physical Xbox B
    orr   r2, r2, #0x10         @ retain native D-up shortcut
    b     modern_face_pressed
.size modern_quick_turn, . - modern_quick_turn

.global modern_reload
.type modern_reload, %function
modern_reload:
    mov   r2, #0x8000           @ guest Y / physical Xbox X
    orr   r2, r2, #0x80         @ retain native D-left shortcut
    b     modern_face_pressed
.size modern_reload, . - modern_reload

.global modern_heal
.type modern_heal, %function
modern_heal:
    ldr   r0, =0x008BE7D8       @ native manager global; r1 is player slot here
    add   r1, r1, r1, lsl #3
    ldr   r0, [r0]
    add   r1, r0, r1, lsl #4
    mov   r2, #0x1000           @ guest X / physical Xbox Y
.size modern_heal, . - modern_heal

.type modern_face_pressed, %function
modern_face_pressed:
    ldr   r0, [r1, #0x8C]
    tst   r0, #0x40             @ D-down owns its stock face-button chords
    ldreq r0, [r1, #0x94]
    andeq r0, r0, r2
    movne r0, #0
    cmp   r0, #0
    movne r0, #1
    bx    lr
.size modern_face_pressed, . - modern_face_pressed
.ltorg

@ Resolve the native contextual-action token after its existing token/slot/manager
@ guards. The caller has an active {r4-r6,lr} frame: tail to its POP, never BX LR.
.global modern_context_action
.type modern_context_action, %function
modern_context_action:
    rsb   r2, r1, r1, lsl #4
    add   r3, r0, #0x140
    add   r2, r3, r2, lsl #3
    ldrb  r2, [r2, #5]
    cmp   r2, #2
    ldrne pc, =0x0049CC64       @ continue stock BL with r0/r1 unchanged
    add   r2, r1, r1, lsl #3
    add   r2, r0, r2, lsl #4
    ldr   r2, [r2, #0x8C]
    tst   r2, #0x140
    ldrne r2, [sp, #12]        @ original caller LR in native {r4-r6,lr} frame
    tstne r2, #0x4000          @ pinned 13-call inventory: clear = UI; set = input
    moveq r0, #0x2000          @ return an input mask; native caller owns edges
    mvnne r0, #0               @ impossible full mask; zero would accept held input
    ldr   pc, =0x0049CC74       @ original POP owns frame restoration
.size modern_context_action, . - modern_context_action
.ltorg
