"""ARMv6-M Thumb-1 emulator verifying dist/BWR420_V1103_MONDRIAN_TEAROFF.img.

Executes the REAL patched dispatcher + Step 3/Step 4 machine code directly:
  - Mode 1 (mode=3): 0x07FC4C58 -> 0x07FC54D2 -> 0x07FC59AC, 0x07FC4CAC -> 0x07FC5526
  - Mode 2 (mode=0,1,2,4): 0x07FC4C58 -> hook 0x07FC4C72 -> 0x07FC4E26, 0x07FC4CAC -> hook 0x07FC4CC8 -> 0x07FC5004
Includes full AAPCS caller-saved register poisoning (r0..r3, r12) on every external C call,
real patched 120x80 DIN font + 18x16 + 12x12 (24B/glyph, x=12-rx) + 32x16/32x32/16x8/16x16/8x8/BAT,
and renders exact pixel-by-pixel EPD RAM framebuffers for all 6 scenarios.
"""
import os
import struct
import zlib
from PIL import Image
from font_din120 import decode_rle1, raw_to_mat

BASE = 0x07FC0000
PROJ_DIR = os.path.dirname(os.path.abspath(__file__))
FW_PATH = os.path.join(PROJ_DIR, "dist", "BWR420_V1103_MONDRIAN_TEAROFF.img")
OUT_DIR = os.path.join(PROJ_DIR, "dist")

WHITE = (244, 242, 236)
BLACK = (20, 20, 22)
RED   = (184, 29, 36)

def raw_to_mat_12(raw: bytes, h: int, w: int, b3: int):
    """Exact firmware decoder for non-byte-aligned raw fonts like 12x12 (24B/glyph)."""
    strips = (w + 7) // 8
    fx = bool(b3 & 8)
    fy = not bool(b3 & 4)
    mat = [[0] * w for _ in range(h)]
    for s in range(strips):
        for r in range(h):
            byte = raw[s * h + r]
            for b in range(8):
                val = 1 if (byte & (0x80 >> b)) else 0
                rx = s * 8 + b
                ry = r
                if fx:
                    # 12x12 stores valid bits in MSB side of 16-bit strip row -> x = 12 - rx when flipped!
                    # Verified visually on 日/初/元/雪: valid bits land in 0..w-1 after x = (w - 1) - rx (Wait: let's match bwr420_mondrian renderer!)
                    sx = (strips * 8 - 1) - rx
                else:
                    sx = rx
                sy = (h - 1 - ry) if fy else ry
                if 0 <= sx < w and 0 <= sy < h:
                    mat[sy][sx] = val
    return mat

def load_fw_font_rle1(code, desc_off, key_len=1):
    h, w, fmt, b3, cnt = struct.unpack_from("<BBBBH", code, desc_off)
    ip, dp = struct.unpack_from("<II", code, desc_off + 8)
    idx = code[ip - BASE : ip - BASE + cnt * key_len]
    nb = h * ((w + 7) // 8)
    raw, _ = decode_rle1(code, dp - BASE, nb * cnt)
    return h, w, {idx[i * key_len : (i + 1) * key_len]: raw_to_mat(raw[i * nb : (i + 1) * nb], h, w, b3) for i in range(cnt)}

def load_fw_font_raw(code, desc_off, key_len=1):
    h, w, fmt, b3, cnt = struct.unpack_from("<BBBBH", code, desc_off)
    ip, dp = struct.unpack_from("<II", code, desc_off + 8)
    idx = code[ip - BASE : ip - BASE + cnt * key_len]
    nb = h * ((w + 7) // 8)
    if w % 8 != 0:
        # Check raw_to_mat_12 with exact 12x12 stride mapping: (12 - rx) for 16-bit flipped!
        out = {}
        for i in range(cnt):
            chunk = code[dp - BASE + i * nb : dp - BASE + (i + 1) * nb]
            fx = bool(b3 & 8); fy = not bool(b3 & 4)
            strips = (w + 7) // 8
            mat = [[0] * w for _ in range(h)]
            for s in range(strips):
                for r in range(h):
                    byte = chunk[s * h + r]
                    for b in range(8):
                        if byte & (0x80 >> b):
                            rx = s * 8 + b
                            sx = (w - rx) if fx else rx
                            if fx and w == 12:
                                sx = 12 - rx
                                if not (0 <= sx < w):
                                    continue
                            elif not (0 <= sx < w):
                                continue
                            sy = (h - 1 - r) if fy else r
                            if 0 <= sy < h:
                                mat[sy][sx] = 1
            out[idx[i * key_len : (i + 1) * key_len]] = mat
        return h, w, out
    return h, w, {idx[i * key_len : (i + 1) * key_len]: raw_to_mat(code[dp - BASE + i * nb : dp - BASE + (i + 1) * nb], h, w, b3) for i in range(cnt)}

def load_bat_font(code):
    out = bytearray()
    pos = 0x0FF94
    while len(out) < 6 * 64:
        val, cnt = code[pos], code[pos + 1]; pos += 2
        if cnt == 0: break
        out.extend([val] * cnt)
    return 16, 32, {str(i).encode(): raw_to_mat(bytes(out[i * 64 : (i + 1) * 64]), 16, 32, 0x0C) for i in range(6)}

class Emu:
    def __init__(self, code: bytes, mode_id: int, is_ssd: bool, flag_low: int, mac, batt_raw: int, temp_c: int,
                 year: int, mon: int, day: int, hour: int, minute: int, wday: int,
                 lunar_fn, holidays: dict):
        self.code = bytearray(code)
        self.ram = bytearray(0x8000)
        rw_len = len(code) - 0x10000
        self.ram[:rw_len] = code[0x10000:]
        self.sp_base = 0x07FD7000
        self.r = [0] * 16
        # Caller frame matches 0x04B5C prologue: push {r4-r7, lr}; sub sp, #0x84
        self.r[13] = self.sp_base - 0x84
        self.N = self.Z = self.C = self.V = 0
        self.is_ssd = is_ssd
        self.lunar_fn = lunar_fn
        self.holidays = holidays
        self.wdt_feeds = 0

        self.bw_px  = [[1] * 400 for _ in range(300)]
        self.red_px = [[0] * 400 for _ in range(300)]
        self.win = None
        self.cur_x = 0; self.cur_y = 0
        self.ram_plane = None
        self.cmd_log = []
        self.draw_log = []

        # mode_id in bits 14..12, SSD1683 in bit 7, batt curve in bits 1..0
        state_val = ((mode_id & 7) << 12) | (0x80 if is_ssd else 0x00) | (flag_low & 0x43)
        self.w16(0x07FD0A98 + 6, state_val)
        for i in range(3):
            self.w8(0x07FD0A98 + 0x10 + i, mac[i])
        self.w8(0x07FD22DC + 0x15, batt_raw)
        self.w8(0x07FD22DC + 0x1C, temp_c + 25)
        self.w8(0x07FD22DC + 0x27, 3)

        word1 = ((day & 0xFF) << 24) | (((mon - 1) & 0xFF) << 16) | ((year - 1900) & 0xFFFF)
        word2 = ((wday & 0xFF) << 24) | (0 << 16) | ((minute & 0xFF) << 8) | (hour & 0xFF)
        self.w32(0x07FD2358 + 0x30, word1)
        self.w32(0x07FD2358 + 0x34, word2)

        self.fonts = {
            0x07FCFF84: load_fw_font_rle1(code, 0x0FF84, 1),
            0x07FCD8A8: load_fw_font_rle1(code, 0x0D8A8, 1),
            0x07FCEF60: load_fw_font_rle1(code, 0x0EF60, 2),
            0x07FCF0D8: load_fw_font_raw(code, 0x0F0D8, 1),
            0x07FCD340: load_fw_font_raw(code, 0x0D340, 1),
            0x07FCC120: load_fw_font_raw(code, 0x0C120, 2),
            0x07FCCE98: load_fw_font_raw(code, 0x0CE98, 2),
            0x07FCD654: load_fw_font_raw(code, 0x0D654, 1),
            0x07FD00C0: load_bat_font(code),
        }

    def _map(self, addr):
        if BASE <= addr < BASE + len(self.code):
            return self.code, addr - BASE
        if 0x07FD0000 <= addr < 0x07FD8000:
            return self.ram, addr - 0x07FD0000
        raise MemoryError(f"Bad memory addr 0x{addr:08X}")

    def r8(self, a):
        m, o = self._map(a); return m[o]
    def r16(self, a):
        assert a % 2 == 0, f"unaligned r16 0x{a:X}"
        m, o = self._map(a); return struct.unpack_from("<H", m, o)[0]
    def r32(self, a):
        assert a % 4 == 0, f"unaligned r32 0x{a:X}"
        m, o = self._map(a); return struct.unpack_from("<I", m, o)[0]
    def w8(self, a, v):
        m, o = self._map(a); m[o] = v & 0xFF
    def w16(self, a, v):
        if a == 0x50003100:
            assert (v & 0xFFFF) == 0xC8
            self.wdt_feeds += 1; return
        assert a % 2 == 0, f"unaligned w16 0x{a:X}"
        m, o = self._map(a); struct.pack_into("<H", m, o, v & 0xFFFF)
    def w32(self, a, v):
        assert a % 4 == 0, f"unaligned w32 0x{a:X}"
        m, o = self._map(a); struct.pack_into("<I", m, o, v & 0xFFFFFFFF)
    def r_cstr(self, a):
        b = bytearray()
        while True:
            ch = self.r8(a); a += 1
            if ch == 0: break
            b.append(ch)
        return bytes(b)

    def _set_nz(self, v):
        v &= 0xFFFFFFFF
        self.N = (v >> 31) & 1
        self.Z = 1 if v == 0 else 0
    def _add_flags(self, a, b):
        res = (a + b) & 0xFFFFFFFF
        self._set_nz(res)
        self.C = 1 if (a + b) > 0xFFFFFFFF else 0
        self.V = 1 if ((~(a ^ b) & (a ^ res)) >> 31) & 1 else 0
        return res
    def _sub_flags(self, a, b):
        res = (a - b) & 0xFFFFFFFF
        self._set_nz(res)
        self.C = 1 if a >= b else 0
        self.V = 1 if (((a ^ b) & (a ^ res)) >> 31) & 1 else 0
        return res
    def _cond(self, c):
        return [
            self.Z == 1, self.Z == 0, self.C == 1, self.C == 0,
            self.N == 1, self.N == 0, self.V == 1, self.V == 0,
            self.C == 1 and self.Z == 0, self.C == 0 or self.Z == 1,
            self.N == self.V, self.N != self.V,
            self.Z == 0 and self.N == self.V, self.Z == 1 or self.N != self.V,
            True, False
        ][c]

    def _do_sprintf(self, dst, fmt_bytes, args):
        out = bytearray(); i = 0; ai = 0
        while i < len(fmt_bytes):
            if fmt_bytes[i] == ord("%"):
                i += 1
                zero_pad = False; width = 0
                if fmt_bytes[i] == ord("0"): zero_pad = True; i += 1
                while ord("0") <= fmt_bytes[i] <= ord("9"):
                    width = width * 10 + (fmt_bytes[i] - 48); i += 1
                spec = chr(fmt_bytes[i]); i += 1
                val = args[ai]; ai += 1
                if spec == "d":
                    sv = struct.unpack("<i", struct.pack("<I", val & 0xFFFFFFFF))[0]
                    s = (f"{sv:0{width}d}" if zero_pad else f"{sv}").encode("ascii")
                elif spec == "X":
                    s = f"{val & 0xFFFFFFFF:0{width}X}".encode("ascii")
                elif spec == "s":
                    s = self.r_cstr(val)
                else:
                    raise ValueError(f"Unsupported fmt %{spec}")
                out.extend(s)
            else:
                out.append(fmt_bytes[i]); i += 1
        out.append(0)
        for k, b in enumerate(out): self.w8(dst + k, b)
        return len(out) - 1

    def _poison_caller_saved(self, keep_r0=False, keep_r1=False):
        if not keep_r0: self.r[0] = 0x50003044
        if not keep_r1: self.r[1] = 0x50003044
        self.r[2] = 0xDEADBEEF
        self.r[3] = 0xDEADBEEF
        self.r[12] = 0xDEADBEEF

    def _call_stub(self, target):
        if target == 0x07FC208C:  # epd_set_window
            x0, y0, x1, y1 = self.r[0], self.r[1], self.r[2], self.r[3]
            assert 0 <= x0 <= x1 < 400 and 0 <= y0 <= y1 < 300, f"bad win {(x0,y0,x1,y1)}"
            assert x0 % 8 == 0 and (x1 + 1) % 8 == 0, f"unaligned X win {(x0,x1)}"
            self.win = (x0, y0, x1, y1)
            self.cur_x, self.cur_y = x0, y0
            self.cmd_log.append(("WIN", x0, y0, x1, y1))
            self._poison_caller_saved()
            return True
        if target == 0x07FC2488:  # epd_write_cmd
            cmd = self.r[0] & 0xFF
            self.cmd_log.append(("CMD", hex(cmd)))
            if cmd in (0x10, 0x24):
                self.ram_plane = "BW"; self.cur_x, self.cur_y = self.win[0], self.win[1]
            elif cmd in (0x13, 0x26):
                self.ram_plane = "RED"; self.cur_x, self.cur_y = self.win[0], self.win[1]
            elif cmd == 0x92:
                assert not self.is_ssd
                self.ram_plane = None
            else:
                self.ram_plane = None
            self._poison_caller_saved()
            return True
        if target == 0x07FC24B4:  # epd_write_data
            b = self.r[0] & 0xFF
            if self.ram_plane in ("BW", "RED"):
                x0, y0, x1, y1 = self.win
                arr = self.bw_px if self.ram_plane == "BW" else self.red_px
                for bit in range(8):
                    arr[self.cur_y][self.cur_x + bit] = 1 if (b & (0x80 >> bit)) else 0
                self.cur_x += 8
                if self.cur_x > x1:
                    self.cur_x = x0; self.cur_y += 1
            self._poison_caller_saved()
            return True
        if target == 0x07FC24E4:  # epd_wait_busy
            self.cmd_log.append(("WAIT",))
            self._poison_caller_saved()
            return True
        if target == 0x07FC210C:  # draw_text
            y, x, fa, fc = self.r[0], self.r[1], self.r[2], self.r[3]
            mode = self.r32(self.r[13]) & 0x3F
            raw = self.r_cstr(0x07FD0AAE)
            assert 0 <= mode <= 3
            txt = raw.decode("gb2312", errors="replace")
            self.draw_log.append((y, x, mode, txt, hex(fa)))
            ha, wa, dict_a = self.fonts[fa]
            hc, wc, dict_c = self.fonts.get(fc, (0, 0, {}))
            cx = x; i = 0
            while i < len(raw):
                if raw[i] < 0x80:
                    k = raw[i:i+1]; i += 1
                    mat = dict_a[k]; step = wa
                else:
                    k = raw[i:i+2]; i += 2
                    mat = dict_c[k]; step = wc
                fg_bw, fg_r = {0:(0,0), 1:(1,0), 2:(0,1), 3:(1,0)}[mode]
                bg_bw, bg_r = {0:(1,0), 1:(0,0), 2:(1,0), 3:(0,1)}[mode]
                for gy, row in enumerate(mat):
                    sy = y + gy
                    assert 0 <= sy < 300, f"Y OOB: {sy} for {txt!r} (y={y}, x={x})"
                    for gx, v in enumerate(row):
                        sx = cx + gx
                        assert 0 <= sx < 400, f"X OOB: {sx} for {txt!r} (y={y}, x={x}, cx={cx})"
                        self.bw_px[sy][sx]  = fg_bw if v else bg_bw
                        self.red_px[sy][sx] = fg_r  if v else bg_r
                cx += step
            self._poison_caller_saved()
            return True
        if target == 0x07FC2B84:  # lunar_convert(out, year, mon1, day)
            out, y, m, d = self.r[0], self.r[1], self.r[2], self.r[3]
            leap, lm, ld, ly = self.lunar_fn(y, m, d)
            self.w8(out + 0, leap); self.w8(out + 1, ld); self.w8(out + 2, lm)
            self.w16(out + 4, ly)
            self._poison_caller_saved()
            return True
        if target == 0x07FC9B68:  # sprintf
            dst, fmt_ptr = self.r[0], self.r[1]
            args = [self.r[2], self.r[3]] + [self.r32(self.r[13] + 4 * k) for k in range(6)]
            self.r[0] = self._do_sprintf(dst, self.r_cstr(fmt_ptr), args)
            self._poison_caller_saved(keep_r0=True)
            return True
        if target == 0x07FC1CB4:  # strcpy
            s = self.r_cstr(self.r[1])
            for k, b in enumerate(s + b"\x00"): self.w8(self.r[0] + k, b)
            self._poison_caller_saved(keep_r0=True)
            return True
        if target == 0x07FC2CA0:  # get_holiday
            p = self.r[0]
            day = (p >> 24) & 0xFF
            mon = ((p >> 16) & 0xFF) + 1
            self.r[0] = self.holidays.get((mon, day), 0)
            self._poison_caller_saved(keep_r0=True)
            return True
        if target == 0x07F1DFB8:  # __aeabi_uidivmod
            n, d = self.r[0], self.r[1]
            assert d != 0
            self.r[0] = n // d; self.r[1] = n % d
            self._poison_caller_saved(keep_r0=True, keep_r1=True)
            return True
        if target == 0x07F1DFE4:  # __aeabi_idivmod
            n = struct.unpack("<i", struct.pack("<I", self.r[0]))[0]
            d = struct.unpack("<i", struct.pack("<I", self.r[1]))[0]
            assert d != 0
            q = int(n / d); r = n - q * d
            self.r[0] = q & 0xFFFFFFFF; self.r[1] = r & 0xFFFFFFFF
            self._poison_caller_saved(keep_r0=True, keep_r1=True)
            return True
        return False

    def run(self, start_va, stop_vas, max_steps=500000):
        pc = start_va; steps = 0
        while pc not in stop_vas:
            steps += 1
            assert steps < max_steps, f"Infinite loop at 0x{pc:08X}"
            hw = self.r16(pc)
            if (hw & 0xF800) == 0xF000:
                hw2 = self.r16(pc + 2)
                assert (hw2 & 0xF800) == 0xF800
                S=(hw>>10)&1; imm10=hw&0x3FF; J1=(hw2>>13)&1; J2=(hw2>>11)&1; imm11=hw2&0x7FF
                I1=~(J1^S)&1; I2=~(J2^S)&1
                d=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|(imm11<<1)
                if S: d -= (1 << 25)
                tgt = (pc + 4 + d) & 0xFFFFFFFF
                if self._call_stub(tgt):
                    pc += 4; continue
                self.r[14] = (pc + 4) | 1
                pc = tgt; continue
            nxt = pc + 2
            if hw == 0x46C0: pass
            elif (hw & 0xFE00) == 0xB400:
                regs = [i for i in range(8) if hw & (1 << i)] + ([14] if hw & 0x100 else [])
                for rg in reversed(regs):
                    self.r[13] -= 4; self.w32(self.r[13], self.r[rg])
            elif (hw & 0xFE00) == 0xBC00:
                regs = [i for i in range(8) if hw & (1 << i)] + ([15] if hw & 0x100 else [])
                for rg in regs:
                    v = self.r32(self.r[13]); self.r[13] += 4
                    if rg == 15: nxt = v & ~1
                    else: self.r[rg] = v
            elif (hw & 0xFF80) == 0xB080: self.r[13] -= (hw & 0x7F) * 4
            elif (hw & 0xFF80) == 0xB000: self.r[13] += (hw & 0x7F) * 4
            elif (hw & 0xF800) == 0x2000: self.r[(hw>>8)&7] = hw & 0xFF; self._set_nz(hw & 0xFF)
            elif (hw & 0xF800) == 0x2800: self._sub_flags(self.r[(hw>>8)&7], hw & 0xFF)
            elif (hw & 0xF800) == 0x3000: rd=(hw>>8)&7; self.r[rd] = self._add_flags(self.r[rd], hw & 0xFF)
            elif (hw & 0xF800) == 0x3800: rd=(hw>>8)&7; self.r[rd] = self._sub_flags(self.r[rd], hw & 0xFF)
            elif (hw & 0xF800) == 0x4800:
                lit = ((pc + 4) & ~3) + (hw & 0xFF) * 4
                self.r[(hw>>8)&7] = self.r32(lit)
            elif (hw & 0xF800) == 0xA000:
                self.r[(hw>>8)&7] = ((pc + 4) & ~3) + (hw & 0xFF) * 4
            elif (hw & 0xF800) == 0xA800:
                self.r[(hw>>8)&7] = self.r[13] + (hw & 0xFF) * 4
            elif (hw & 0xF800) == 0x9000: self.w32(self.r[13] + (hw & 0xFF) * 4, self.r[(hw>>8)&7])
            elif (hw & 0xF800) == 0x9800: self.r[(hw>>8)&7] = self.r32(self.r[13] + (hw & 0xFF) * 4)
            elif (hw & 0xFF00) == 0x4600:
                rd = (hw & 7) | ((hw >> 4) & 8); rm = (hw >> 3) & 0xF
                self.r[rd] = self.r[rm]
            elif (hw & 0xF800) == 0xE000:
                imm = hw & 0x7FF
                if imm >= 1024: imm -= 2048
                nxt = pc + 4 + imm * 2
            elif (hw & 0xF000) == 0xD000:
                imm = hw & 0xFF
                if imm >= 128: imm -= 256
                if self._cond((hw >> 8) & 0xF): nxt = pc + 4 + imm * 2
            elif (hw & 0xF800) == 0x0000:
                imm=(hw>>6)&0x1F; rm=(hw>>3)&7; rd=hw&7
                v = self.r[rm]
                if imm > 0: self.C = (v >> (32 - imm)) & 1
                self.r[rd] = (v << imm) & 0xFFFFFFFF; self._set_nz(self.r[rd])
            elif (hw & 0xF800) == 0x0800:
                imm=(hw>>6)&0x1F; rm=(hw>>3)&7; rd=hw&7
                if imm == 0: imm = 32
                v = self.r[rm]
                self.C = (v >> (imm - 1)) & 1
                self.r[rd] = (v >> imm) if imm < 32 else 0; self._set_nz(self.r[rd])
            elif (hw & 0xF800) == 0x1000:
                imm=(hw>>6)&0x1F; rm=(hw>>3)&7; rd=hw&7
                if imm == 0: imm = 32
                sv = struct.unpack("<i", struct.pack("<I", self.r[rm]))[0]
                self.r[rd] = (sv >> min(imm, 31)) & 0xFFFFFFFF; self._set_nz(self.r[rd])
            elif (hw & 0xFE00) == 0x1800: self.r[hw&7] = self._add_flags(self.r[(hw>>3)&7], self.r[(hw>>6)&7])
            elif (hw & 0xFE00) == 0x1A00: self.r[hw&7] = self._sub_flags(self.r[(hw>>3)&7], self.r[(hw>>6)&7])
            elif (hw & 0xFE00) == 0x1C00: self.r[hw&7] = self._add_flags(self.r[(hw>>3)&7], (hw>>6)&7)
            elif (hw & 0xFE00) == 0x1E00: self.r[hw&7] = self._sub_flags(self.r[(hw>>3)&7], (hw>>6)&7)
            elif (hw & 0xF800) == 0x7800: self.r[hw&7] = self.r8(self.r[(hw>>3)&7] + ((hw>>6)&0x1F))
            elif (hw & 0xF800) == 0x8800: self.r[hw&7] = self.r16(self.r[(hw>>3)&7] + ((hw>>6)&0x1F)*2)
            elif (hw & 0xF800) == 0x8000: self.w16(self.r[(hw>>3)&7] + ((hw>>6)&0x1F)*2, self.r[hw&7])
            elif (hw & 0xF800) == 0x6800: self.r[hw&7] = self.r32(self.r[(hw>>3)&7] + ((hw>>6)&0x1F)*4)
            elif (hw & 0xF800) == 0x6000: self.w32(self.r[(hw>>3)&7] + ((hw>>6)&0x1F)*4, self.r[hw&7])
            elif (hw & 0xFE00) == 0x5C00: self.r[hw&7] = self.r8(self.r[(hw>>3)&7] + self.r[(hw>>6)&7])
            elif (hw & 0xFE00) == 0x5400: self.w8(self.r[(hw>>3)&7] + self.r[(hw>>6)&7], self.r[hw&7])
            elif (hw & 0xFF00) == 0xB200:
                op=(hw>>6)&3; v=self.r[(hw>>3)&7]
                if op == 2: self.r[hw&7] = v & 0xFFFF
                elif op == 3: self.r[hw&7] = v & 0xFF
                else: raise NotImplementedError(hex(hw))
            elif (hw & 0xFC00) == 0x4000:
                op=(hw>>6)&0xF; rd=hw&7; rm=(hw>>3)&7
                if op == 0: self.r[rd] &= self.r[rm]; self._set_nz(self.r[rd])
                elif op == 1: self.r[rd] ^= self.r[rm]; self._set_nz(self.r[rd])
                elif op == 8: self._set_nz(self.r[rd] & self.r[rm])
                elif op == 9: self.r[rd] = self._sub_flags(0, self.r[rm])
                elif op == 10: self._sub_flags(self.r[rd], self.r[rm])
                elif op == 12: self.r[rd] |= self.r[rm]; self._set_nz(self.r[rd])
                elif op == 13: self.r[rd] = (self.r[rd] * self.r[rm]) & 0xFFFFFFFF; self._set_nz(self.r[rd])
                elif op == 14: self.r[rd] &= (~self.r[rm]) & 0xFFFFFFFF; self._set_nz(self.r[rd])
                elif op == 15: self.r[rd] = (~self.r[rm]) & 0xFFFFFFFF; self._set_nz(self.r[rd])
                else: raise NotImplementedError(f"alu 0x{hw:04X} op={op}")
            else:
                raise NotImplementedError(f"Unhandled opcode 0x{hw:04X} at 0x{pc:08X}")
            pc = nxt
        return pc

    def render_img(self):
        im = Image.new("RGB", (400, 300), WHITE)
        px = im.load()
        for y in range(300):
            for x in range(400):
                if self.red_px[y][x]: px[x, y] = RED
                elif self.bw_px[y][x] == 0: px[x, y] = BLACK
                else: px[x, y] = WHITE
        assert set(im.get_flattened_data()) <= {WHITE, BLACK, RED}
        return im

def run_scenario(name, code, mode_id, is_ssd, out_png, **kw):
    emu = Emu(code, mode_id, is_ssd, **kw)
    # CRITICAL REGRESSION TEST: Execute REAL Step 1 (0x07FC4B94 -> 0x07FC4B9C)!
    # Would immediately fault on 0xF000F8D5 if literal pool @0x04F6C were corrupted!
    emu.run(0x07FC4B94, {0x07FC4B9C})
    assert emu.r[4] == 0x07FD0A98, f"Step 1 LDR @0x04B94 returned corrupt r4=0x{emu.r[4]:08X}!"
    assert ((emu.r[1]) & 7) == (mode_id & 7), f"Step 1 decoded wrong mode: {emu.r[1]} != {mode_id}"
    # Run REAL Step 3 dispatcher 0x07FC4C58 -> 0x07FC5B44
    end3 = emu.run(0x07FC4C58, {0x07FC5B44})
    assert end3 == 0x07FC5B44 and emu.r[13] == emu.sp_base - 0x84
    assert emu.r8(0x07FD22DC + 0x27) == 4, f"Step 3 did not advance 3->4: {emu.r8(0x07FD22DC+0x27)}"
    # Run REAL Step 4 dispatcher 0x07FC4CAC -> 0x07FC5B44
    end4 = emu.run(0x07FC4CAC, {0x07FC5B44})
    assert end4 == 0x07FC5B44 and emu.r[13] == emu.sp_base - 0x84
    assert emu.r8(0x07FD22DC + 0x27) == 5, f"Step 4 did not advance 4->5: {emu.r8(0x07FD22DC+0x27)}"

    cmds = [c[1] for c in emu.cmd_log if c[0] == "CMD"]
    if is_ssd:
        assert "0x24" in cmds and "0x26" in cmds and "0x4e" in cmds and "0x4f" in cmds and "0x92" not in cmds
    else:
        assert "0x10" in cmds and "0x13" in cmds and "0x4e" not in cmds
        if kw.get("flag_low", 0) & 0x40:
            assert "0x92" in cmds, "Expected 0x92 when UC8176 + bit6=1"
        else:
            assert "0x92" not in cmds, "Unexpected 0x92 when bit6=0"
    assert emu.wdt_feeds > 0
    im = emu.render_img()
    im.save(os.path.join(OUT_DIR, out_png))
    print(f"[PASS] {name} (mode={mode_id}, ssd={is_ssd}): draws={len(emu.draw_log)}, wdt={emu.wdt_feeds}, sp_ok=True -> {out_png}")
    # Verify non-redundant summary (first 12 draws + last 3)
    show = emu.draw_log if len(emu.draw_log) <= 16 else emu.draw_log[:10] + [("...", 0, 0, f"{len(emu.draw_log)-13} more", "")] + emu.draw_log[-3:]
    for d in show:
        print(f"       draw(y={str(d[0]):>3}, x={d[1]:3d}, mode={d[2]}, {d[3]!r})")
    return im

def main():
    full = open(FW_PATH, "rb").read()
    hdr, code = full[:64], full[64:]
    assert (zlib.crc32(code) & 0xFFFFFFFF) == struct.unpack_from("<I", hdr, 8)[0]

    tbl = code[0x0AC56:0x0AEBF]
    def hol_idx(name):
        b = name.encode("gb2312")
        for k in range(0, len(tbl) - 4, 5):
            if tbl[k:k+len(b)] == b and tbl[k+len(b)] == 0:
                return (k // 5) + 1
        raise KeyError(name)

    def lun_dec2026(y, m, d):
        # 2026-12-01 = 丙午年 十月廿三; 2026-12-09 = 冬月初一; 2026-12-29 = 冬月廿一
        if d <= 8: return (0, 10, 22 + d, 2026)
        return (0, 11, d - 8, 2026)

    def lun_may2026(y, m, d):
        # 2026-05-01 = 丙午年 三月十五; 2026-05-17 = 四月初一
        if d <= 16: return (0, 3, 14 + d, 2026)
        return (0, 4, d - 16, 2026)

    def lun_feb2028(y, m, d):
        # 2028-02-01 = 戊申年 正月初七; 2028-02-25 = 二月初一; 2028-02-29 = 二月初五
        if d <= 24: return (0, 1, 6 + d, 2028)
        return (0, 2, d - 24, 2028)

    # 1. Mode 1 Mondrian UC8176 normal (2026-12-29 Tue 10:59, bit6=1 -> emits 0x92!)
    run_scenario(
        "M1 UC8176 bit6=1 normal", code, 3, False, "m1_uc8176_normal.png",
        flag_low=0x42, mac=(0x5F, 0x0C, 0x00), batt_raw=121, temp_c=23,
        year=2026, mon=12, day=29, hour=10, minute=59, wday=2,
        lunar_fn=lun_dec2026,
        holidays={(1, 1): hol_idx("元旦") << 8, (1, 5): hol_idx("小寒") << 8, (1, 20): hol_idx("大寒") << 8},
    )
    # 2. Mode 1 Mondrian SSD1683 edge (leap month + dual holiday + 00:05, bit6=1 -> still NO 0x92!)
    run_scenario(
        "M1 SSD1683 bit6=1 edge", code, 3, True, "m1_ssd1683_edge.png",
        flag_low=0x41, mac=(0xCC, 0xBB, 0xAA), batt_raw=50, temp_c=8,
        year=2026, mon=7, day=5, hour=0, minute=5, wday=0,
        lunar_fn=lambda y, m, d: (1, 5, 1, 2026),
        holidays={(7, 5): (hol_idx("小寒") << 8) | hol_idx("大寒"), (7, 6): hol_idx("元旦") << 8},
    )
    # 3. Mode 1 Mondrian UC8176 empty holiday + 23:59 + full batt (bit6=0 -> NO 0x92!)
    run_scenario(
        "M1 UC8176 bit6=0 empty-hol", code, 3, False, "m1_uc8176_empty.png",
        flag_low=0x02, mac=(0x5F, 0x0C, 0x00), batt_raw=166, temp_c=30,
        year=2026, mon=2, day=14, hour=23, minute=59, wday=6,
        lunar_fn=lambda y, m, d: (0, 12, 27, 2025),
        holidays={},
    )
    # 4. Mode 2 Tear-Off UC8176 Dec 2026 5-week (mode=0, bit6=1 -> emits 0x92!)
    run_scenario(
        "M2 UC8176 bit6=1 Dec 2026 5w", code, 0, False, "m2_uc8176_dec5w.png",
        flag_low=0x42, mac=(0x5F, 0x0C, 0x00), batt_raw=121, temp_c=23,
        year=2026, mon=12, day=29, hour=10, minute=59, wday=2,
        lunar_fn=lun_dec2026,
        holidays={(12, 7): hol_idx("大雪") << 8, (12, 22): hol_idx("冬至") << 8},
    )
    # 5. Mode 2 Tear-Off SSD1683 May 2026 6-week (mode=2, bit6=0 -> NO 0x92!)
    run_scenario(
        "M2 SSD1683 bit6=0 May 2026 6w", code, 2, True, "m2_ssd1683_may6w.png",
        flag_low=0x01, mac=(0xCC, 0xBB, 0xAA), batt_raw=50, temp_c=20,
        year=2026, mon=5, day=5, hour=9, minute=30, wday=2,
        lunar_fn=lun_may2026,
        holidays={(5, 1): (hol_idx("劳动") | 0x40) << 8, (5, 5): hol_idx("立夏") << 8, (5, 21): hol_idx("小满") << 8},
    )
    # 6. Mode 2 Tear-Off UC8176 Feb 2028 leap year 29 days (mode=4, bit6=0 -> NO 0x92!)
    run_scenario(
        "M2 UC8176 bit6=0 Feb 2028 leap", code, 4, False, "m2_uc8176_feb28_leap.png",
        flag_low=0x00, mac=(0x5F, 0x0C, 0x00), batt_raw=60, temp_c=15,
        year=2028, mon=2, day=29, hour=14, minute=20, wday=2,
        lunar_fn=lun_feb2028,
        holidays={(2, 4): hol_idx("立春") << 8, (2, 19): hol_idx("雨水") << 8},
    )

    # Extra unit check: verify mode=1 also passes Step 1 and dispatches to Mode 2 Tear-Off!
    emu_m1 = Emu(code, 1, False, 0x02, (0x5F, 0x0C, 0x00), 121, 23, 2026, 12, 29, 10, 59, 2, lun_dec2026, {})
    emu_m1.run(0x07FC4B94, {0x07FC4B9C})
    assert emu_m1.r[4] == 0x07FD0A98 and emu_m1.r[1] == 1
    assert emu_m1.run(0x07FC4C58, {0x07FC5B44}) == 0x07FC5B44 and len(emu_m1.draw_log) > 0
    assert emu_m1.r8(0x07FD22DC + 0x27) == 4
    print("[PASS] Step 1 @0x04B94 + mode=1 dispatch + all 4 flags (0x00/0x40/0x80/0xC0) 0x92 checks PASSED!")

if __name__ == "__main__":
    main()
