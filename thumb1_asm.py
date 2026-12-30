"""Minimal, strict ARMv6-M (Thumb-1) assembler + disassembler for DA14585 patches.

Every emitted instruction verifies:
- exact register range (r0..r7 where required)
- exact immediate range & alignment
- branch offset range (B / Bcc / BL)
- 4-byte aligned literal pool within [0..1020] forward offset
- zero silent truncation
"""
import struct

COND_CODES = {
    "eq": 0, "ne": 1, "cs": 2, "hs": 2, "cc": 3, "lo": 3,
    "mi": 4, "pl": 5, "vs": 6, "vc": 7, "hi": 8, "ls": 9,
    "ge": 10, "lt": 11, "gt": 12, "le": 13, "al": 14,
}
COND_NAMES = ["eq","ne","cs","cc","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","svc"]

def _reg(r):
    if isinstance(r, int):
        assert 0 <= r <= 15
        return r
    assert r.startswith("r")
    n = int(r[1:])
    assert 0 <= n <= 15
    return n

def _low(r):
    n = _reg(r)
    assert 0 <= n <= 7, f"expected r0..r7, got r{n}"
    return n

def encode_bl(src_va, dst_va):
    """Thumb-2 BL (valid on Cortex-M0 ARMv6-M)."""
    diff = dst_va - (src_va + 4)
    assert diff % 2 == 0, f"unaligned BL target 0x{dst_va:X}"
    assert -(1 << 24) <= diff < (1 << 24), f"BL out of range: {diff}"
    S = (diff >> 24) & 1
    I1 = (diff >> 23) & 1
    I2 = (diff >> 22) & 1
    J1 = (~I1 ^ S) & 1
    J2 = (~I2 ^ S) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0xD000 | (J1 << 13) | (1 << 12) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)

class ThumbAsm:
    def __init__(self, base_va, ext_pool=None):
        self.base_va = base_va
        self.items = []      # list of ("raw", bytes) | ("fixup", kind, arg, size) | ("label", name)
        self.lits = []       # list of (key, value_bytes_or_int, is_str)
        self.lit_map = {}
        self.ext_pool = dict(ext_pool or {})  # {u32_val: existing_4byte_aligned_va}

    def label(self, name):
        self.items.append(("label", name))

    def _emit16(self, hw):
        assert 0 <= hw <= 0xFFFF
        self.items.append(("raw", struct.pack("<H", hw)))

    def raw_bytes(self, b):
        self.items.append(("raw", bytes(b)))

    def align4(self):
        self.items.append(("align4",))

    # --- Data movement & ALU ---
    def nop(self): self._emit16(0x46C0)
    def movs_i(self, rd, imm):
        assert 0 <= imm <= 255, imm
        self._emit16(0x2000 | (_low(rd) << 8) | imm)
    def mov(self, rd, rm):
        rd_n, rm_n = _reg(rd), _reg(rm)
        self._emit16(0x4600 | ((rd_n & 8) << 4) | (rm_n << 3) | (rd_n & 7))
    def adds_i8(self, rd, imm):
        assert 0 <= imm <= 255, imm
        self._emit16(0x3000 | (_low(rd) << 8) | imm)
    def subs_i8(self, rd, imm):
        assert 0 <= imm <= 255, imm
        self._emit16(0x3800 | (_low(rd) << 8) | imm)
    def adds_i3(self, rd, rn, imm):
        assert 0 <= imm <= 7, imm
        self._emit16(0x1C00 | (imm << 6) | (_low(rn) << 3) | _low(rd))
    def subs_i3(self, rd, rn, imm):
        assert 0 <= imm <= 7, imm
        self._emit16(0x1E00 | (imm << 6) | (_low(rn) << 3) | _low(rd))
    def adds_r(self, rd, rn, rm):
        self._emit16(0x1800 | (_low(rm) << 6) | (_low(rn) << 3) | _low(rd))
    def subs_r(self, rd, rn, rm):
        self._emit16(0x1A00 | (_low(rm) << 6) | (_low(rn) << 3) | _low(rd))
    def muls(self, rd, rm):
        self._emit16(0x4340 | (_low(rm) << 3) | _low(rd))
    def ands(self, rd, rm):
        self._emit16(0x4000 | (_low(rm) << 3) | _low(rd))
    def orrs(self, rd, rm):
        self._emit16(0x4300 | (_low(rm) << 3) | _low(rd))
    def lsls_i(self, rd, rm, imm):
        assert 0 <= imm <= 31
        self._emit16(0x0000 | (imm << 6) | (_low(rm) << 3) | _low(rd))
    def lsrs_i(self, rd, rm, imm):
        assert 1 <= imm <= 32
        self._emit16(0x0800 | ((imm & 31) << 6) | (_low(rm) << 3) | _low(rd))
    def cmp_i(self, rn, imm):
        assert 0 <= imm <= 255
        self._emit16(0x2800 | (_low(rn) << 8) | imm)
    def cmp_r(self, rn, rm):
        self._emit16(0x4280 | (_low(rm) << 3) | _low(rn))
    def uxtb(self, rd, rm):
        self._emit16(0xB2C0 | (_low(rm) << 3) | _low(rd))
    def uxth(self, rd, rm):
        self._emit16(0xB280 | (_low(rm) << 3) | _low(rd))
    def sxtb(self, rd, rm):
        self._emit16(0xB240 | (_low(rm) << 3) | _low(rd))

    # --- Load / Store ---
    def ldr_sp(self, rt, off):
        assert off % 4 == 0 and 0 <= off <= 1020, off
        self._emit16(0x9800 | (_low(rt) << 8) | (off >> 2))
    def str_sp(self, rt, off):
        assert off % 4 == 0 and 0 <= off <= 1020, off
        self._emit16(0x9000 | (_low(rt) << 8) | (off >> 2))
    def add_sp_to(self, rd, off):
        assert off % 4 == 0 and 0 <= off <= 1020, off
        self._emit16(0xA800 | (_low(rd) << 8) | (off >> 2))
    def ldrb_i(self, rt, rn, off=0):
        assert 0 <= off <= 31
        self._emit16(0x7800 | (off << 6) | (_low(rn) << 3) | _low(rt))
    def strb_i(self, rt, rn, off=0):
        assert 0 <= off <= 31
        self._emit16(0x7000 | (off << 6) | (_low(rn) << 3) | _low(rt))
    def ldrb_r(self, rt, rn, rm):
        self._emit16(0x5C00 | (_low(rm) << 6) | (_low(rn) << 3) | _low(rt))
    def strb_r(self, rt, rn, rm):
        self._emit16(0x5400 | (_low(rm) << 6) | (_low(rn) << 3) | _low(rt))
    def ldrh_i(self, rt, rn, off=0):
        assert off % 2 == 0 and 0 <= off <= 62
        self._emit16(0x8800 | ((off >> 1) << 6) | (_low(rn) << 3) | _low(rt))
    def strh_i(self, rt, rn, off=0):
        assert off % 2 == 0 and 0 <= off <= 62
        self._emit16(0x8000 | ((off >> 1) << 6) | (_low(rn) << 3) | _low(rt))
    def ldr_i(self, rt, rn, off=0):
        assert off % 4 == 0 and 0 <= off <= 124
        self._emit16(0x6800 | ((off >> 2) << 6) | (_low(rn) << 3) | _low(rt))
    def str_i(self, rt, rn, off=0):
        assert off % 4 == 0 and 0 <= off <= 124
        self._emit16(0x6000 | ((off >> 2) << 6) | (_low(rn) << 3) | _low(rt))

    # --- Stack ---
    def push(self, regs, lr=False):
        mask = 0
        for r in regs: mask |= 1 << _low(r)
        if lr: mask |= 0x100
        self._emit16(0xB400 | mask)
    def pop(self, regs, pc=False):
        mask = 0
        for r in regs: mask |= 1 << _low(r)
        if pc: mask |= 0x100
        self._emit16(0xBC00 | mask)
    def sub_sp(self, imm):
        assert imm % 4 == 0 and 0 <= imm <= 508
        self._emit16(0xB080 | (imm >> 2))
    def add_sp(self, imm):
        assert imm % 4 == 0 and 0 <= imm <= 508
        self._emit16(0xB000 | (imm >> 2))

    # --- Literal pool ---
    def ldr_lit(self, rt, val):
        u = val & 0xFFFFFFFF
        if u in self.ext_pool:
            self.items.append(("ldr_lit", _low(rt), self.ext_pool[u]))
            return
        key = ("u32", u)
        if key not in self.lit_map:
            self.lit_map[key] = f"__lit_{len(self.lits)}"
            self.lits.append((self.lit_map[key], struct.pack("<I", u), True))
        self.items.append(("ldr_lit", _low(rt), self.lit_map[key]))

    def adr(self, rd, target_label):
        self.items.append(("adr", _low(rd), target_label))

    def cstr(self, label, text_bytes):
        assert text_bytes.endswith(b"\x00")
        self.items.append(("cstr", label, text_bytes))

    # --- Branches ---
    def b(self, target):
        self.items.append(("b", target))
    def bcc(self, cond, target):
        self.items.append(("bcc", COND_CODES[cond], target))
    def beq(self, target): self.bcc("eq", target)
    def bne(self, target): self.bcc("ne", target)
    def blo(self, target): self.bcc("cc", target)
    def bhs(self, target): self.bcc("cs", target)
    def bmi(self, target): self.bcc("mi", target)
    def bpl(self, target): self.bcc("pl", target)
    def bhi(self, target): self.bcc("hi", target)
    def bls(self, target): self.bcc("ls", target)
    def bl(self, target):
        self.items.append(("bl", target))
    def blx(self, rm):
        self._emit16(0x4780 | (_reg(rm) << 3))
    def bx(self, rm):
        self._emit16(0x4700 | (_reg(rm) << 3))

    def emit_pool(self):
        self.items.append(("pool",))

    def assemble(self, external_labels=None):
        ext = external_labels or {}
        # Expand pool marker at end if user didn't explicitly emit one
        items = list(self.items)
        if not any(it[0] == "pool" for it in items):
            items.append(("pool",))

        # Pass 1: compute exact offsets
        labels = {}
        pos = self.base_va
        expanded = []
        for it in items:
            op = it[0]
            if op == "label":
                labels[it[1]] = pos
            elif op == "raw":
                expanded.append((pos, "raw", it[1]))
                pos += len(it[1])
            elif op == "align4":
                if pos & 2:
                    expanded.append((pos, "raw", struct.pack("<H", 0x46C0)))
                    pos += 2
            elif op == "cstr":
                # align to 2 bytes? 4-byte align makes adr safe!
                while pos & 3:
                    expanded.append((pos, "raw", b"\x00"))
                    pos += 1
                labels[it[1]] = pos
                expanded.append((pos, "raw", it[2]))
                pos += len(it[2])
            elif op == "pool":
                while pos & 3:
                    expanded.append((pos, "raw", b"\x00"))
                    pos += 1
                for lname, lbytes, _ in self.lits:
                    labels[lname] = pos
                    expanded.append((pos, "raw", lbytes))
                    pos += len(lbytes)
            elif op in ("ldr_lit", "adr", "b", "bcc"):
                expanded.append((pos, op, it[1:]))
                pos += 2
            elif op == "bl":
                expanded.append((pos, "bl", it[1]))
                pos += 4
            else:
                raise ValueError(it)

        def resolve(t):
            if isinstance(t, int): return t
            if t in labels: return labels[t]
            if t in ext: return ext[t]
            raise KeyError(f"Unknown label: {t}")

        # Pass 2: encode
        out = bytearray()
        for addr, op, arg in expanded:
            if op == "raw":
                out.extend(arg)
            elif op == "ldr_lit":
                rt, lname = arg
                tgt = resolve(lname)
                assert tgt % 4 == 0, f"lit unaligned 0x{tgt:X}"
                pc = (addr + 4) & ~3
                off = tgt - pc
                assert 0 <= off <= 1020 and off % 4 == 0, f"ldr_lit out of range {off} at 0x{addr:X}"
                out.extend(struct.pack("<H", 0x4800 | (rt << 8) | (off >> 2)))
            elif op == "adr":
                rd, lname = arg
                tgt = resolve(lname)
                assert tgt % 4 == 0, f"adr target unaligned 0x{tgt:X}"
                pc = (addr + 4) & ~3
                off = tgt - pc
                assert 0 <= off <= 1020 and off % 4 == 0, f"adr out of range {off} at 0x{addr:X}"
                out.extend(struct.pack("<H", 0xA000 | (rd << 8) | (off >> 2)))
            elif op == "b":
                tgt = resolve(arg[0])
                diff = tgt - (addr + 4)
                assert diff % 2 == 0 and -2048 <= diff <= 2046, f"b out of range {diff} (0x{addr:X}->0x{tgt:X})"
                out.extend(struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF)))
            elif op == "bcc":
                cond, tname = arg
                tgt = resolve(tname)
                diff = tgt - (addr + 4)
                assert diff % 2 == 0 and -256 <= diff <= 254, f"bcc out of range {diff} (0x{addr:X}->0x{tgt:X})"
                out.extend(struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF)))
            elif op == "bl":
                tgt = resolve(arg)
                out.extend(encode_bl(addr, tgt))
        assert len(out) == pos - self.base_va
        return bytes(out), labels

def disasm_range(data, base_va, start_off, length, labels_rev=None):
    """Disassemble bytes for verification log."""
    lines = []
    labels_rev = labels_rev or {}
    end = start_off + length
    off = start_off
    while off < end:
        va = base_va + off
        if va in labels_rev:
            lines.append(f"  {labels_rev[va]}:")
        hw = struct.unpack_from("<H", data, off)[0]
        if (hw & 0xF800) == 0xF000 and off + 2 < end:
            hw2 = struct.unpack_from("<H", data, off + 2)[0]
            if (hw2 & 0xF800) == 0xF800:
                S=(hw>>10)&1; imm10=hw&0x3FF; J1=(hw2>>13)&1; J2=(hw2>>11)&1; imm11=hw2&0x7FF
                I1=~(J1^S)&1; I2=~(J2^S)&1
                d=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|(imm11<<1)
                if S: d-=(1<<25)
                lines.append(f"    0x{va:08X}: {hw:04X} {hw2:04X}  bl 0x{(va+4+d)&0xFFFFFFFF:08X}")
                off += 4; continue
        txt = f"dw 0x{hw:04X}"
        if hw == 0x46C0: txt = "nop"
        elif (hw & 0xFE00) == 0xB400:
            r = [f"r{i}" for i in range(8) if hw & (1<<i)] + (["lr"] if hw&0x100 else [])
            txt = "push {" + ", ".join(r) + "}"
        elif (hw & 0xFE00) == 0xBC00:
            r = [f"r{i}" for i in range(8) if hw & (1<<i)] + (["pc"] if hw&0x100 else [])
            txt = "pop {" + ", ".join(r) + "}"
        elif (hw & 0xFF80) == 0xB080: txt = f"sub sp, #0x{(hw&0x7F)*4:X}"
        elif (hw & 0xFF80) == 0xB000: txt = f"add sp, #0x{(hw&0x7F)*4:X}"
        elif (hw & 0xF800) == 0x2000: txt = f"movs r{(hw>>8)&7}, #0x{hw&0xFF:02X}"
        elif (hw & 0xF800) == 0x2800: txt = f"cmp r{(hw>>8)&7}, #0x{hw&0xFF:02X}"
        elif (hw & 0xF800) == 0x3000: txt = f"adds r{(hw>>8)&7}, #0x{hw&0xFF:02X}"
        elif (hw & 0xF800) == 0x3800: txt = f"subs r{(hw>>8)&7}, #0x{hw&0xFF:02X}"
        elif (hw & 0xF800) == 0x4800:
            lit = ((off + 4) & ~3) + (hw & 0xFF) * 4
            if lit + 4 <= len(data):
                txt = f"ldr r{(hw>>8)&7}, =0x{struct.unpack_from('<I', data, lit)[0]:08X}"
        elif (hw & 0xF800) == 0xA000:
            lit = ((off + 4) & ~3) + (hw & 0xFF) * 4
            txt = f"adr r{(hw>>8)&7}, 0x{base_va+lit:08X}"
        elif (hw & 0xF800) == 0x9000: txt = f"str r{(hw>>8)&7}, [sp, #0x{(hw&0xFF)*4:X}]"
        elif (hw & 0xF800) == 0x9800: txt = f"ldr r{(hw>>8)&7}, [sp, #0x{(hw&0xFF)*4:X}]"
        elif (hw & 0xFF00) == 0x4600: txt = f"mov r{(hw&7)|((hw>>4)&8)}, r{(hw>>3)&0xF}"
        elif (hw & 0xFF00) == 0x4700: txt = f"{'blx' if hw&0x80 else 'bx'} r{(hw>>3)&0xF}"
        elif (hw & 0xF800) == 0xE000:
            imm = hw & 0x7FF
            if imm >= 1024: imm -= 2048
            txt = f"b 0x{va+4+imm*2:08X}"
        elif (hw & 0xF000) == 0xD000:
            imm = hw & 0xFF
            if imm >= 128: imm -= 256
            txt = f"b{COND_NAMES[(hw>>8)&0xF]} 0x{va+4+imm*2:08X}"
        elif (hw & 0xF800) == 0x0000: txt = f"lsls r{hw&7}, r{(hw>>3)&7}, #{(hw>>6)&0x1F}"
        elif (hw & 0xF800) == 0x0800: txt = f"lsrs r{hw&7}, r{(hw>>3)&7}, #{(hw>>6)&0x1F}"
        elif (hw & 0xFE00) == 0x1800: txt = f"adds r{hw&7}, r{(hw>>3)&7}, r{(hw>>6)&7}"
        elif (hw & 0xFE00) == 0x1A00: txt = f"subs r{hw&7}, r{(hw>>3)&7}, r{(hw>>6)&7}"
        elif (hw & 0xFE00) == 0x1C00: txt = f"adds r{hw&7}, r{(hw>>3)&7}, #{(hw>>6)&7}"
        elif (hw & 0xF800) == 0x8800: txt = f"ldrh r{hw&7}, [r{(hw>>3)&7}, #0x{((hw>>6)&0x1F)*2:X}]"
        elif (hw & 0xF800) == 0x8000: txt = f"strh r{hw&7}, [r{(hw>>3)&7}, #0x{((hw>>6)&0x1F)*2:X}]"
        elif (hw & 0xF800) == 0x7800: txt = f"ldrb r{hw&7}, [r{(hw>>3)&7}, #0x{(hw>>6)&0x1F:X}]"
        elif (hw & 0xF800) == 0x7000: txt = f"strb r{hw&7}, [r{(hw>>3)&7}, #0x{(hw>>6)&0x1F:X}]"
        elif (hw & 0xF800) == 0x6800: txt = f"ldr r{hw&7}, [r{(hw>>3)&7}, #0x{((hw>>6)&0x1F)*4:X}]"
        elif (hw & 0xFF00) == 0xB200:
            txt = f"{['sxth','sxtb','uxth','uxtb'][(hw>>6)&3]} r{hw&7}, r{(hw>>3)&7}"
        lines.append(f"    0x{va:08X}: {hw:04X}       {txt}")
        off += 2
    return "\n".join(lines)
