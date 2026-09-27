"""ARMv6K/VFPv2 subset interpreter for executing the native
HID->game remapper (0x473DEC) and its callee on original vs patched images (tests/test_menu_triggers.py).
Unsupported encodings raise, so nothing is silently approximated.
VFP arithmetic uses float32 rounding via struct; both images run the same
native VFP code, so equivalence does not depend on bit-exact VFP modelling.
"""
import struct

BASE = 0x100000


def f32(x):
    return struct.unpack('<f', struct.pack('<f', x))[0]


def bits(x):
    return struct.unpack('<I', struct.pack('<f', x))[0]


def fl(u):
    return struct.unpack('<f', struct.pack('<I', u & 0xFFFFFFFF))[0]


class CPU:
    def __init__(self, code, memory, stop):
        self.code, self.mem, self.stop = code, memory, stop
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = False
        self.s = [0.0] * 32
        self.trace = []

    # ---- memory
    def rd(self, a, n):
        a &= 0xFFFFFFFF
        off = a - BASE
        if all((a + i) in self.mem for i in range(n)):
            return int.from_bytes(bytes(self.mem[a + i] for i in range(n)), 'little')
        if 0 <= off <= len(self.code) - n and not any((a + i) in self.mem for i in range(n)):
            return int.from_bytes(self.code[off:off + n], 'little')
        raise AssertionError(f'read of unmapped {a:#x}')

    def wr(self, a, v, n):
        a &= 0xFFFFFFFF
        if BASE <= a < BASE + len(self.code) and a < 0x8AA000:
            raise AssertionError(f'write into code/RO at {a:#x}')
        for i in range(n):
            if (a + i) not in self.mem:
                raise AssertionError(f'write to unmapped {a + i:#x}')
            self.mem[a + i] = (v >> (8 * i)) & 0xFF

    # ---- helpers
    def cond(self, c):
        N, Z, C, V = self.N, self.Z, self.C, self.V
        return [Z, not Z, C, not C, N, not N, V, not V, C and not Z, (not C) or Z,
                N == V, N != V, (not Z) and N == V, Z or N != V, True, None][c]

    def shift(self, val, kind, amt, carry, reg_form):
        val &= 0xFFFFFFFF
        if reg_form:
            amt &= 0xFF
            if amt == 0:
                return val, carry
        if kind == 0:  # LSL
            if amt == 0:
                return val, carry
            if amt < 32:
                return (val << amt) & 0xFFFFFFFF, bool(val >> (32 - amt) & 1)
            return 0, bool(val & 1) if amt == 32 else False
        if kind == 1:  # LSR
            if amt == 0 and not reg_form:
                amt = 32
            if amt < 32:
                return val >> amt, bool(val >> (amt - 1) & 1)
            return 0, bool(val >> 31) if amt == 32 else False
        if kind == 2:  # ASR
            if amt == 0 and not reg_form:
                amt = 32
            sval = val - (1 << 32) if val >> 31 else val
            if amt >= 32:
                r = 0xFFFFFFFF if val >> 31 else 0
                return r, bool(val >> 31)
            return (sval >> amt) & 0xFFFFFFFF, bool(sval >> (amt - 1) & 1)
        if amt == 0 and not reg_form:  # RRX
            return (val >> 1) | (int(carry) << 31), bool(val & 1)
        amt &= 31
        if amt == 0:
            return val, bool(val >> 31)
        r = ((val >> amt) | (val << (32 - amt))) & 0xFFFFFFFF
        return r, bool(r >> 31)

    def op2(self, w):
        if w & 0x02000000:
            imm, rot = w & 0xFF, ((w >> 8) & 0xF) * 2
            v = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            return v, (bool(v >> 31) if rot else self.C)
        rm, kind = w & 0xF, (w >> 5) & 3
        if w & 0x10:
            amt = self.r[(w >> 8) & 0xF] & 0xFF
            return self.shift(self.reg(rm), kind, amt, self.C, True)
        return self.shift(self.reg(rm), kind, (w >> 7) & 31, self.C, False)

    def reg(self, n):
        return self.r[n] & 0xFFFFFFFF

    # ---- run
    def run(self, pc, limit=20000):
        for _ in range(limit):
            if pc == self.stop:
                return
            if pc % 4:
                raise AssertionError(f'thumb/unaligned pc {pc:#x}')
            w = self.rd(pc, 4)
            self.trace.append(pc)
            self.r[15] = pc + 8
            nxt = pc + 4
            c = w >> 28
            if c == 0xF:
                raise AssertionError(f'unconditional space {w:#010x} at {pc:#x}')
            if not self.cond(c):
                pc = nxt
                continue
            pc = self.exec(w, nxt, pc)
        raise AssertionError('instruction limit')

    def exec(self, w, nxt, pc):
        r = self.r
        if w & 0x0FFFFFFF == 0x0320F000:
            return nxt  # NOP
        if w & 0x0FFFFFF0 == 0x012FFF10:  # BX
            return self.reg(w & 0xF)
        if w & 0x0E000000 == 0x0A000000:  # B/BL
            imm = w & 0xFFFFFF
            imm -= 0x1000000 if imm & 0x800000 else 0
            if w & 0x01000000:
                r[14] = nxt
            return (pc + 8 + imm * 4) & 0xFFFFFFFF
        if w & 0x0FFF03F0 == 0x06BF0070:  # SXTH (rotation 0)
            if (w >> 10) & 3:
                raise AssertionError('sxth rotate')
            v = self.reg(w & 0xF) & 0xFFFF
            r[(w >> 12) & 0xF] = (v - 0x10000 if v & 0x8000 else v) & 0xFFFFFFFF
            return nxt
        if w & 0x0E000000 == 0x08000000:  # LDM/STM
            rn = (w >> 16) & 0xF
            lst = [i for i in range(16) if w >> i & 1]
            base, n = self.reg(rn), len(lst)
            P, U, S, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
            if S:
                raise AssertionError('ldm/stm S bit')
            start = (base + (4 if P else 0)) if U else (base - 4 * n + (0 if P else 4))
            newpc = nxt
            for i, reg in enumerate(lst):
                a = start + 4 * i
                if L:
                    v = self.rd(a, 4)
                    if reg == 15:
                        newpc = v
                    else:
                        r[reg] = v
                else:
                    self.wr(a, self.reg(reg), 4)
            if W:
                r[rn] = (base + 4 * n if U else base - 4 * n) & 0xFFFFFFFF
            return newpc
        if w & 0x0E000F00 == 0x0C000B00:  # VPUSH/VPOP/VLDM/VSTM doubles
            P, U, D, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
            rn, vd = (w >> 16) & 0xF, (D << 4) | ((w >> 12) & 0xF)
            cnt = (w & 0xFF) // 2
            base = self.reg(rn)
            start = base - 8 * cnt if (P and not U) else base
            for i in range(2 * cnt):
                sreg = 2 * vd + i
                if L:
                    self.s[sreg] = fl(self.rd(start + 4 * i, 4))
                else:
                    self.wr(start + 4 * i, bits(self.s[sreg]), 4)
            if W:
                r[rn] = (base + 8 * cnt if U else base - 8 * cnt) & 0xFFFFFFFF
            return nxt
        if w & 0x0F200F00 == 0x0D000A00:  # VLDR/VSTR single
            sd = ((w >> 12) & 0xF) << 1 | (w >> 22) & 1
            rn = (w >> 16) & 0xF
            b = (pc + 8) & ~3 if rn == 15 else self.reg(rn)
            a = b + (1 if w & 0x00800000 else -1) * (w & 0xFF) * 4
            if w & 0x00100000:
                self.s[sd] = fl(self.rd(a, 4))
            else:
                self.wr(a, bits(self.s[sd]), 4)
            return nxt
        if w & 0x0FE00F7F == 0x0E000A10:  # VMOV S<->R
            sn = ((w >> 16) & 0xF) << 1 | (w >> 7) & 1
            rt = (w >> 12) & 0xF
            if w & 0x00100000:
                r[rt] = bits(self.s[sn])
            else:
                self.s[sn] = fl(self.reg(rt))
            return nxt
        d = ((w >> 12) & 0xF) << 1 | (w >> 22) & 1
        n = ((w >> 16) & 0xF) << 1 | (w >> 7) & 1
        m = (w & 0xF) << 1 | (w >> 5) & 1
        if w & 0x0FBF0FD0 == 0x0EB80AC0:  # VCVT.F32.S32
            v = bits(self.s[m])
            self.s[d] = f32(float(v - (1 << 32) if v >> 31 else v))
            return nxt
        if w & 0x0FBF0FD0 == 0x0EBD0AC0:  # VCVT.S32.F32 round toward zero
            x = self.s[m]
            v = int(x) if x == x else 0
            v = max(-0x80000000, min(0x7FFFFFFF, v))
            self.s[d] = fl(v & 0xFFFFFFFF)
            return nxt
        vops = {0x0E200A00: lambda a, b: a * b, 0x0E800A00: lambda a, b: a / b if b else float('inf'),
                0x0E300A00: lambda a, b: a + b}
        if w & 0x0FB00F50 in vops:
            self.s[d] = f32(vops[w & 0x0FB00F50](self.s[n], self.s[m]))
            return nxt
        # extra load/store: LDRH/STRH/LDRSH/LDRSB/LDRD/STRD
        if w & 0x0E000090 == 0x00000090 and (w >> 5) & 3:
            P, U, I, W, L = (w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1, (w >> 20) & 1
            rn, rt, sh = (w >> 16) & 0xF, (w >> 12) & 0xF, (w >> 5) & 3
            off = (((w >> 4) & 0xF0) | (w & 0xF)) if I else self.reg(w & 0xF)
            b = (pc + 8) if rn == 15 else self.reg(rn)
            a = (b + off if U else b - off) & 0xFFFFFFFF
            ea = a if P else b
            if L:
                if sh == 1:
                    r[rt] = self.rd(ea, 2)
                elif sh == 2:
                    v = self.rd(ea, 1); r[rt] = (v - 0x100 if v & 0x80 else v) & 0xFFFFFFFF
                else:
                    v = self.rd(ea, 2); r[rt] = (v - 0x10000 if v & 0x8000 else v) & 0xFFFFFFFF
            else:
                if sh == 1:
                    self.wr(ea, self.reg(rt), 2)
                elif sh == 2:  # LDRD
                    r[rt] = self.rd(ea, 4); r[rt + 1] = self.rd(ea + 4, 4)
                else:  # STRD
                    self.wr(ea, self.reg(rt), 4); self.wr(ea + 4, self.reg(rt + 1), 4)
            if W or not P:
                r[rn] = a
            return nxt
        if w & 0x0FC000F0 == 0x00000090:  # MUL/MLA
            rd_, rs, rm = (w >> 16) & 0xF, (w >> 8) & 0xF, w & 0xF
            v = self.reg(rm) * self.reg(rs)
            if w & 0x00200000:
                v += self.reg((w >> 12) & 0xF)
            r[rd_] = v & 0xFFFFFFFF
            if w & 0x00100000:
                self.N, self.Z = bool(r[rd_] >> 31), r[rd_] == 0
            return nxt
        if w & 0x0C000000 == 0x04000000:  # LDR/STR/LDRB/STRB
            I, P, U, B, W, L = [(w >> k) & 1 for k in (25, 24, 23, 22, 21, 20)]
            rn, rt = (w >> 16) & 0xF, (w >> 12) & 0xF
            off = self.op2(w & ~0x02000000 | 0)[0] if I else (w & 0xFFF)
            if I and w & 0x10:
                raise AssertionError('reg-shift in LDR')
            b = (pc + 8) if rn == 15 else self.reg(rn)
            a = (b + off if U else b - off) & 0xFFFFFFFF
            ea = a if P else b
            size = 1 if B else 4
            if L:
                v = self.rd(ea, size)
                if W or not P:
                    r[rn] = a
                if rt == 15:
                    return v
                r[rt] = v
            else:
                self.wr(ea, self.reg(rt) if rt != 15 else pc + 8, size)
                if W or not P:
                    r[rn] = a
            return nxt
        if w & 0x0C000000 == 0:  # data processing
            opc, S = (w >> 21) & 0xF, bool(w & 0x00100000)
            if not S and opc in (8, 9, 10, 11):
                raise AssertionError(f'misc instruction {w:#010x} at {pc:#x}')
            rn, rd_ = (w >> 16) & 0xF, (w >> 12) & 0xF
            a = self.reg(rn) if rn != 15 else pc + 8
            b, sc = self.op2(w)
            C, V = self.C, self.V
            if opc in (0, 8): res = a & b; C = sc
            elif opc in (1, 9): res = a ^ b; C = sc
            elif opc in (2, 10): res = a - b; C = a >= b; V = bool(((a ^ b) & (a ^ res)) >> 31 & 1)
            elif opc == 3: res = b - a; C = b >= a; V = bool(((b ^ a) & (b ^ res)) >> 31 & 1)
            elif opc in (4, 11): res = a + b; C = res > 0xFFFFFFFF; V = bool((~(a ^ b) & (a ^ res)) >> 31 & 1)
            elif opc == 5: res = a + b + int(self.C); C = res > 0xFFFFFFFF; V = bool((~(a ^ b) & (a ^ res)) >> 31 & 1)
            elif opc == 6: res = a - b - (1 - int(self.C)); C = a >= b + (1 - int(self.C)); V = bool(((a ^ b) & (a ^ res)) >> 31 & 1)
            elif opc == 12: res = a | b; C = sc
            elif opc == 13: res = b; C = sc
            elif opc == 14: res = a & ~b; C = sc
            elif opc == 15: res = ~b; C = sc
            else:
                raise AssertionError(f'unsupported dp {w:#010x}')
            res &= 0xFFFFFFFF
            if S:
                if rd_ == 15:
                    raise AssertionError('S with pc')
                self.N, self.Z, self.C, self.V = bool(res >> 31), res == 0, C, V
            if opc not in (8, 9, 10, 11):
                if rd_ == 15:
                    return res
                r[rd_] = res
            return nxt
        raise AssertionError(f'unsupported {w:#010x} at {pc:#x}')
