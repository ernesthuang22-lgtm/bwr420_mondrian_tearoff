"""Build BWR420_V1103_MONDRIAN_TEAROFF.img:
  - Mode 1 (时间模式 1): 创意 2 · 蒙德里安构成 (Mondrian Grid)
  - Mode 2 (日历模式 2): 日历创意 1 · 撕页撞色 (Tear-Off Split)
  - Shared 120x80 Bahnschrift Bold Condensed font + shared fill_rect (UC8176 & SSD1683)

Strictly solid WHITE / BLACK / RED. Read-only on BWR420_V1103.img.
Never touches BLE / SUOTA (0x0000fef5) / ADC / SPI Flash / RTC / Mode 3 Image.
"""
import os
import struct
import zlib
from thumb1_asm import ThumbAsm, encode_bl, disasm_range
from font_din120 import build_split_poster_font, CLOCK_H, FONT_DATA_CAPACITY

BASE = 0x07FC0000
FW_IN = os.environ.get("BWR420_FW_IN", "BWR420_V1103.img")
PROJ_DIR = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(PROJ_DIR, "dist")
os.makedirs(DIST_DIR, exist_ok=True)

# Verified firmware APIs
FN_SET_WIN   = 0x07FC208C
FN_DRAW_TEXT = 0x07FC210C
FN_EPD_CMD   = 0x07FC2488
FN_EPD_DATA  = 0x07FC24B4
FN_EPD_WAIT  = 0x07FC24E4
FN_LUNAR     = 0x07FC2B84
FN_HOLIDAY   = 0x07FC2CA0
FN_STRCPY    = 0x07FC1CB4
FN_SPRINTF   = 0x07FC9B68
FN_ROM_DIV   = 0x07F1DFB8

G_STATE      = 0x07FD0A98   # +0x06 flags, +0x10..0x12 MAC, +0x16 strbuf
G_DEV        = 0x07FD22DC   # +0x15 batt_raw, +0x1C temp+25, +0x27 step
G_TIME       = 0x07FD2358   # +0x30 word1, +0x34 word2
WDT_REG      = 0x50003100

# Fonts
F_CLOCK      = 0x07FCFF84   # shared 120x80 DIN
F_32x16      = 0x07FCD8A8
F_32x32      = 0x07FCEF60
F_18x16      = 0x07FCF0D8
F_16x8       = 0x07FCD340
F_16x16      = 0x07FCC120
F_12x12      = 0x07FCCE98
F_8x8        = 0x07FCD654
F_BAT        = 0x07FD00C0

# Reused string tables
S_WEEKDAY    = 0x07FD0212   # stride 3
S_LUNAR_MON  = 0x07FD00D0   # stride 5
S_LUNAR_DAY  = 0x07FD0111   # stride 5
S_TIANGAN    = 0x07FD01D0   # stride 3
S_DIZHI      = 0x07FD01EE   # stride 3
S_MONTH_DAYS = 0x07FCAB94   # uint8[12]
S_HOL_NAMES  = 0x07FCAC56   # stride 5
S_HOL_FMT1   = 0x07FD0923   # "%s节"
S_HOL_FMT2   = 0x07FD0928   # "%s年"
S_TODAY      = 0x07FC5800   # "今天是"
S_TOMORROW   = 0x07FC5808   # "明天是"
S_DAYS_LATER = 0x07FC5810   # "%d天后"
S_FMT_WEEK   = 0x07FC5BDE   # "星期%s"
S_FMT_TEMP   = 0x07FC5BE8   # "%dA"
S_FMT_INT    = 0x07FD08F1   # "%d"
S_FMT_MACVOLT= 0x07FD08F4   # "%02X%02X%02X %dv%02d"
S_FMT_02D    = 0x07FD0904   # "%02d"
STEP_EXIT_VA = 0x07FC5B3A   # self-contained [G_DEV+0x27]++ -> 0x05B44

# Approved patch windows (payload offsets)
M1_S3_KEEP_START = 0x05976  # batt calc (54B untouched)
M1_S3_START      = 0x059AC
M1_S3_END        = 0x05B3A  # 398B

M1_S4_START      = 0x05526
M1_S4_END        = 0x05790  # 618B

M2_HOOK_S3       = 0x04C72  # 2B branch -> M2_S3 (0x04E26)
M2_HOOK_S4       = 0x04CC8  # 2B branch -> M2_S4 (0x05004)
M2_S3_START      = 0x04E26
M2_S3_END        = 0x04F6C  # 326B (STRICTLY preserves 0x04F6C..0x04F6F = G_STATE for Step 1 LDR @0x04B94!)
M2_S3_TAIL_START = 0x04F70
M2_S3_TAIL_END   = 0x04FB8  # 72B (keeps literal pool 0x04FB8..0x05003 untouched!)
M2_S4_START      = 0x05004
M2_S4_END        = 0x05216  # 530B (includes bypassed 0x051A6..0x05215 tail!)

M2_LUN_START     = 0x0544C
M2_LUN_END       = 0x054D2  # 134B pure old Mode 2 code (after "请对时\0\0" string!)

CAVE_START       = 0x0A2A4
CAVE_END         = 0x0A2E4  # 64B verified unreferenced cave (shared strings!)

HELPERS_START    = 0x05834
HELPERS_END      = 0x0594E  # 282B replaced old Mode 2 tail (fill_rect + calc_batt + fmt_hol_name!)

M2_EXTRA_START   = 0x05338
M2_EXTRA_END     = 0x053B2  # 122B replaced old Mode 2 footer tail (fmt_mac_volt + m2_wkbar!)

FONT_DATA_OFF    = 0x0F0E8
FONT_DESC_OFF    = 0x0FF84

def _u16(a, rd, val):
    if 0 <= val <= 255:
        a.movs_i(rd, val)
    elif val == 256:
        a.movs_i(rd, 1); a.lsls_i(rd, rd, 8)
    elif 256 < val <= 510:
        a.movs_i(rd, 255); a.adds_i8(rd, val - 255)
    else:
        a.ldr_lit(rd, val)

def _fill(a, x0, y0, x1, y1, bw, red):
    a.movs_i("r0", bw); a.str_sp("r0", 0)
    a.movs_i("r0", red); a.str_sp("r0", 4)
    _u16(a, "r0", x0); _u16(a, "r1", y0)
    _u16(a, "r2", x1); _u16(a, "r3", y1)
    a.bl("fill_rect")

def _text(a, y, x, fa, fc, mode):
    a.movs_i("r0", mode); a.str_sp("r0", 0)
    _u16(a, "r0", y); _u16(a, "r1", x)
    a.ldr_lit("r2", fa); a.ldr_lit("r3", fc)
    a.bl(FN_DRAW_TEXT)

def _scan_pool(code, pool_start, pool_end, min_va):
    m = {}
    for off in range(pool_start, pool_end, 4):
        va = BASE + off
        if va - min_va <= 1020:
            v = struct.unpack_from("<I", code, off)[0]
            if v not in m:
                m[v] = va
    return m

def build_cave(orig_code):
    """64B verified unreferenced cave (0x0A2A4..0x0A2E4): tight shared GB2312 format strings."""
    a = ThumbAsm(BASE + CAVE_START)
    a.cstr("s_tg_dz", "%s%s年\x00".encode("gb2312"))
    a.cstr("s_lun_n", "%s%s\x00".encode("gb2312"))
    a.cstr("s_lun_l", "闰%s%s\x00".encode("gb2312"))
    a.cstr("s_mon_fmt", "%d月\x00".encode("gb2312"))
    a.emit_pool()
    return a.assemble()

def build_helpers(orig_code, shared):
    """282B at 0x05834..0x0594E (old Mode 2 tail): shared fill_rect + m2_draw_wkbar."""
    a = ThumbAsm(BASE + HELPERS_START)

    # ===== fill_rect(x0, y0, x1, y1, [sp,#0]=bw, [sp,#4]=red) =====
    a.label("fill_rect")
    a.push(["r4", "r5", "r6", "r7"], lr=True); a.sub_sp(12)
    a.mov("r4", "r0"); a.mov("r5", "r1")
    a.subs_r("r6", "r2", "r0"); a.adds_i3("r6", "r6", 1); a.lsrs_i("r6", "r6", 3)
    a.subs_r("r7", "r3", "r1"); a.adds_i3("r7", "r7", 1)
    a.muls("r6", "r7"); a.str_sp("r6", 0)
    a.bl(FN_SET_WIN)
    a.ldr_lit("r0", G_STATE); a.ldrh_i("r0", "r0", 6)
    a.str_sp("r0", 4); a.movs_i("r0", 0); a.str_sp("r0", 8)
    a.label("fr_pass")
    a.ldr_sp("r0", 4); a.lsls_i("r0", "r0", 24); a.bpl("fr_uc")
    a.movs_i("r0", 0x4E); a.bl(FN_EPD_CMD)
    a.lsrs_i("r0", "r4", 3); a.bl(FN_EPD_DATA)
    a.movs_i("r0", 0x4F); a.bl(FN_EPD_CMD)
    a.uxtb("r0", "r5"); a.bl(FN_EPD_DATA)
    a.lsrs_i("r0", "r5", 8); a.bl(FN_EPD_DATA)
    a.ldr_sp("r1", 8)
    a.movs_i("r0", 0x24); a.lsls_i("r2", "r1", 1); a.adds_r("r0", "r0", "r2"); a.b("fr_cmd")
    a.label("fr_uc")
    a.ldr_sp("r1", 8)
    a.movs_i("r0", 0x10); a.cmp_i("r1", 0); a.beq("fr_cmd"); a.adds_i3("r0", "r0", 3)
    a.label("fr_cmd"); a.bl(FN_EPD_CMD)
    a.ldr_sp("r1", 8)
    a.cmp_i("r1", 0); a.bne("fr_br"); a.ldr_sp("r6", 0x20); a.b("fr_go")
    a.label("fr_br"); a.ldr_sp("r6", 0x24)
    a.label("fr_go"); a.ldr_sp("r7", 0)
    a.label("fr_loop")
    a.cmp_i("r7", 0); a.beq("fr_end")
    a.mov("r0", "r6"); a.bl(FN_EPD_DATA)
    a.uxtb("r0", "r7"); a.cmp_i("r0", 0); a.bne("fr_nw")
    a.ldr_lit("r0", WDT_REG); a.movs_i("r1", 0xC8); a.strh_i("r1", "r0", 0)
    a.label("fr_nw"); a.subs_i3("r7", "r7", 1); a.b("fr_loop")
    a.label("fr_end")
    a.ldr_sp("r0", 8); a.adds_i3("r0", "r0", 1); a.str_sp("r0", 8); a.cmp_i("r0", 2); a.blo("fr_pass")
    # Match original draw_glyph @0x07FC2A48: send 0x92 ONLY when UC8176 (bit7==0) AND bit6==1
    a.ldr_sp("r0", 4)
    a.lsls_i("r1", "r0", 24); a.bmi("fr_done")
    a.lsls_i("r1", "r0", 25); a.bpl("fr_done")
    a.movs_i("r0", 0x92); a.bl(FN_EPD_CMD)
    a.label("fr_done"); a.bl(FN_EPD_WAIT)
    a.add_sp(12); a.pop(["r4", "r5", "r6", "r7"], pc=True)

    # ===== m2_draw_wkbar(): draws 日..六 @ y=124 + 2px black rule y=139..140 =====
    a.label("m2_draw_wkbar")
    a.push(["r4", "r5"], lr=True); a.sub_sp(8)
    a.ldr_lit("r4", G_STATE); a.adds_i8("r4", 0x16)
    a.movs_i("r5", 0)
    a.label("wk_l")
    a.cmp_i("r5", 7); a.bhs("wk_d")
    a.movs_i("r0", 3); a.muls("r0", "r5"); a.ldr_lit("r1", S_WEEKDAY); a.adds_r("r1", "r1", "r0")
    a.mov("r0", "r4"); a.bl(FN_STRCPY)
    a.movs_i("r0", 0); a.cmp_i("r5", 0); a.beq("wk_r"); a.cmp_i("r5", 6); a.bne("wk_b")
    a.label("wk_r"); a.movs_i("r0", 2)
    a.label("wk_b"); a.str_sp("r0", 0)
    a.movs_i("r0", 124); a.movs_i("r1", 56); a.muls("r1", "r5"); a.adds_i8("r1", 26)
    a.ldr_lit("r2", F_12x12); a.ldr_lit("r3", F_12x12); a.bl(FN_DRAW_TEXT)
    a.adds_i3("r5", "r5", 1); a.b("wk_l")
    a.label("wk_d")
    _fill(a, 8, 139, 391, 140, 0x00, 0x00)
    a.add_sp(8); a.pop(["r4", "r5"], pc=True)

    a.emit_pool()
    return a.assemble(shared)

def build_m2_extra(orig_code, shared):
    """122B at 0x05338..0x053B2 (old Mode 2 tail): shared fmt_mac_volt()."""
    a = ThumbAsm(BASE + M2_EXTRA_START)
    # ===== fmt_mac_volt() -> formats "%02X%02X%02X %dv%02d" into G_STRBUF =====
    a.label("fmt_mac_volt")
    a.push(["r4", "r5"], lr=True); a.sub_sp(12)
    a.ldr_lit("r0", G_DEV); a.ldrb_i("r5", "r0", 0x15)
    a.mov("r0", "r5"); a.movs_i("r1", 10); a.bl(FN_ROM_DIV)
    a.adds_i8("r0", 25); a.movs_i("r1", 10); a.bl(FN_ROM_DIV); a.mov("r4", "r0")
    a.mov("r0", "r5"); a.movs_i("r1", 100); a.bl(FN_ROM_DIV)
    a.adds_i8("r1", 50); a.mov("r0", "r1"); a.movs_i("r1", 100); a.bl(FN_ROM_DIV)
    a.ldr_lit("r0", G_STATE)
    a.ldrb_i("r3", "r0", 0x11); a.ldrb_i("r2", "r0", 0x12); a.ldrb_i("r0", "r0", 0x10)
    a.str_sp("r0", 0); a.str_sp("r4", 4); a.str_sp("r1", 8)
    a.ldr_lit("r1", S_FMT_MACVOLT); a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16); a.bl(FN_SPRINTF)
    a.add_sp(12); a.pop(["r4", "r5"], pc=True)
    a.emit_pool()
    return a.assemble(shared)

def build_m1_s4_and_helpers(orig_code, shared):
    """Mode 1 (Mondrian) Step 4 (0x05526..0x05790, 618B)."""
    ext_pool = _scan_pool(orig_code, 0x057B4, 0x05834, BASE + M1_S4_START)
    a = ThumbAsm(BASE + M1_S4_START, ext_pool=ext_pool)

    # ===== Mode 1 Step 4 entry @ 0x05526 =====
    # Room 3 (Bottom-Left, BLACK x=0..167, y=156..299)
    _fill(a, 0, 156, 167, 299, 0x00, 0x00)
    # Bottom-right Mondrian RED corner echo (x=368..399, y=284..299)
    _fill(a, 368, 284, 399, 299, 0x00, 0xFF)
    # Bottom offset vertical BLACK bar (x=168..175, y=152..299)
    _fill(a, 168, 152, 175, 299, 0x00, 0x00)

    # Room 4: giant BLACK minute '59' (mode=0) @ (y=168, x=208)
    a.ldr_lit("r0", G_TIME)
    a.ldr_i("r6", "r0", 0x30)   # word1
    a.ldr_i("r1", "r0", 0x34)   # word2
    a.lsrs_i("r2", "r1", 8); a.uxtb("r2", "r2")
    a.ldr_lit("r4", G_STATE); a.adds_i8("r4", 0x16)
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_02D); a.bl(FN_SPRINTF)
    _text(a, 168, 208, F_CLOCK, F_16x16, 0)

    # Lunar + year inside Room 3 (WHITE on BLACK, y=174): '丙午年' x=16, '冬月廿一' x=72
    a.add_sp_to("r3", 0x58)
    a.movs_i("r0", 174); a.movs_i("r1", 72); a.movs_i("r2", 16)
    a.bl("draw_lunar_pair")

    # White 2px hairline inside Room 3 (16,198..143,199)
    _fill(a, 16, 198, 143, 199, 0xFF, 0x00)

    # Store base date (year, mon0, day) for holiday scan (lunar already @ sp+0x58 from Step 3!)
    a.ldr_lit("r0", 0x076C); a.adds_r("r0", "r6", "r0"); a.uxth("r0", "r0")
    a.str_sp("r0", 0x20)
    a.lsrs_i("r1", "r6", 16); a.uxtb("r1", "r1"); a.str_sp("r1", 0x24)
    a.lsrs_i("r2", "r6", 24); a.str_sp("r2", 0x28)
    # Up to 3 upcoming holidays inside Room 3 (WHITE on BLACK, y=208,230,252, x=16)
    a.movs_i("r5", 0); a.movs_i("r6", 0)
    a.label("mh_loop")
    a.cmp_i("r5", 31); a.bhs("mh_done")
    a.cmp_i("r6", 3); a.bhs("mh_done")
    a.ldr_sp("r0", 0x28); a.lsls_i("r0", "r0", 24)
    a.ldr_sp("r1", 0x24); a.lsls_i("r1", "r1", 16); a.orrs("r0", "r1")
    a.ldr_sp("r1", 0x20); a.ldr_lit("r2", 0x076C); a.subs_r("r1", "r1", "r2"); a.uxth("r1", "r1"); a.orrs("r0", "r1")
    a.ldr_lit("r1", G_TIME); a.ldr_i("r1", "r1", 0x34); a.bl(FN_HOLIDAY)
    a.cmp_i("r0", 0); a.beq("mh_next")
    a.str_sp("r0", 0x2C)
    a.lsrs_i("r7", "r0", 8); a.uxtb("r7", "r7"); a.cmp_i("r7", 0); a.beq("mh_t0")
    a.mov("r0", "r7"); a.mov("r1", "r5"); a.mov("r2", "r6"); a.bl("draw_hol_wb")
    a.adds_i3("r6", "r6", 1); a.cmp_i("r6", 3); a.bhs("mh_done")
    a.label("mh_t0")
    a.ldr_sp("r0", 0x2C); a.uxtb("r7", "r0"); a.cmp_i("r7", 0); a.beq("mh_next")
    a.mov("r0", "r7"); a.mov("r1", "r5"); a.mov("r2", "r6"); a.bl("draw_hol_wb")
    a.adds_i3("r6", "r6", 1)
    a.label("mh_next")
    a.ldr_sp("r1", 0x24); a.ldr_lit("r0", S_MONTH_DAYS); a.ldrb_r("r0", "r0", "r1")
    a.cmp_i("r1", 1); a.bne("mh_dim")
    a.ldr_sp("r3", 0x20); a.movs_i("r2", 3); a.ands("r2", "r3"); a.bne("mh_dim")
    a.adds_i3("r0", "r0", 1)
    a.label("mh_dim")
    a.ldr_sp("r2", 0x28); a.adds_i3("r2", "r2", 1); a.cmp_r("r2", "r0"); a.bls("mh_dok")
    a.movs_i("r2", 1); a.adds_i3("r1", "r1", 1); a.cmp_i("r1", 12); a.blo("mh_mok")
    a.movs_i("r1", 0); a.ldr_sp("r3", 0x20); a.adds_i3("r3", "r3", 1); a.str_sp("r3", 0x20)
    a.label("mh_mok"); a.str_sp("r1", 0x24)
    a.label("mh_dok"); a.str_sp("r2", 0x28); a.adds_i3("r5", "r5", 1); a.b("mh_loop")

    a.label("mh_done")
    # MAC + Voltage footer inside Room 3 (WHITE on BLACK, y=278, x=16)
    a.bl("fmt_mac_volt")
    _text(a, 278, 16, F_8x8, F_16x16, 1)
    a.b(STEP_EXIT_VA)

    # ===== Helper: draw_hol_wb(r0=entry, r1=day_off, r2=idx) WHITE on BLACK @ x=16, y=208+22*idx =====
    a.label("draw_hol_wb")
    a.push(["r4", "r5", "r6", "r7"], lr=True); a.sub_sp(12)
    a.mov("r4", "r0"); a.mov("r5", "r1")
    a.movs_i("r6", 22); a.muls("r6", "r2"); a.adds_i8("r6", 208)
    a.ldr_lit("r7", G_STATE); a.adds_i8("r7", 0x16); a.mov("r0", "r7")
    a.cmp_i("r5", 0); a.bne("dw_1"); a.adr("r1", BASE + 0x05800); a.bl(FN_STRCPY); a.b("dw_p")
    a.label("dw_1"); a.cmp_i("r5", 1); a.bne("dw_n"); a.adr("r1", BASE + 0x05808); a.bl(FN_STRCPY); a.b("dw_p")
    a.label("dw_n"); a.adr("r1", BASE + 0x05810); a.mov("r2", "r5"); a.bl(FN_SPRINTF)
    a.label("dw_p")
    a.movs_i("r0", 1); a.str_sp("r0", 0); a.mov("r0", "r6"); a.movs_i("r1", 16)
    a.ldr_lit("r2", F_16x8); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)
    a.mov("r0", "r4"); a.bl("fmt_hol_name")
    a.movs_i("r0", 1); a.str_sp("r0", 0); a.mov("r0", "r6"); a.movs_i("r1", 64)
    a.ldr_lit("r2", F_16x8); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)
    a.add_sp(12); a.pop(["r4", "r5", "r6", "r7"], pc=True)

    # ===== Shared helper: fmt_hol_name(r0=entry_u8) -> writes into G_STRBUF =====
    a.label("fmt_hol_name")
    a.push(["r4"], lr=True); a.sub_sp(4)
    a.mov("r4", "r0")
    a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16)
    a.movs_i("r3", 5)
    a.lsls_i("r1", "r4", 25); a.bpl("fhn_sol")
    a.movs_i("r2", 0x1F); a.ands("r2", "r4"); a.muls("r2", "r3"); a.subs_i3("r2", "r2", 5)
    a.ldr_lit("r3", S_HOL_NAMES); a.adds_r("r2", "r3", "r2")
    a.lsls_i("r1", "r4", 26); a.ldr_lit("r1", S_HOL_FMT1); a.bpl("fhn_ok"); a.ldr_lit("r1", S_HOL_FMT2)
    a.label("fhn_ok"); a.bl(FN_SPRINTF); a.add_sp(4); a.pop(["r4"], pc=True)
    a.label("fhn_sol")
    a.movs_i("r2", 0x3F); a.ands("r2", "r4"); a.muls("r2", "r3"); a.subs_i3("r2", "r2", 5)
    a.ldr_lit("r3", S_HOL_NAMES); a.adds_r("r1", "r3", "r2"); a.bl(FN_STRCPY)
    a.add_sp(4); a.pop(["r4"], pc=True)

    # ===== Shared helper: calc_batt() -> r0 in 0..5 (exact match to 0x05510/0x05976!) =====
    a.label("calc_batt")
    a.push(["r4", "r5"], lr=True)
    a.ldr_lit("r0", G_STATE); a.ldrh_i("r0", "r0", 6)
    a.lsls_i("r1", "r0", 30); a.bpl("cb_nb1")
    a.movs_i("r4", 0x73); a.movs_i("r5", 0xA5); a.b("cb_go")
    a.label("cb_nb1")
    a.lsls_i("r1", "r0", 31); a.beq("cb_def")
    a.movs_i("r4", 0x37); a.movs_i("r5", 0x73); a.b("cb_go")
    a.label("cb_def")
    a.movs_i("r4", 0x23); a.movs_i("r5", 0x41)
    a.label("cb_go")
    a.ldr_lit("r0", G_DEV); a.ldrb_i("r2", "r0", 0x15)
    a.cmp_r("r5", "r2"); a.bhs("cb_lo")
    a.movs_i("r0", 5); a.pop(["r4", "r5"], pc=True)
    a.label("cb_lo")
    a.cmp_r("r4", "r2"); a.bhi("cb_zero")
    a.subs_r("r1", "r5", "r4")       # span = max - min
    a.lsrs_i("r3", "r1", 1)          # span // 2 (exact rounding match!)
    a.subs_r("r0", "r2", "r4")       # diff = batt - min
    a.movs_i("r2", 5); a.muls("r0", "r2")
    a.adds_r("r0", "r0", "r3")
    a.bl(FN_ROM_DIV)                 # r0 = q
    a.movs_i("r1", 6); a.bl(FN_ROM_DIV)  # r1 = q % 6
    a.mov("r0", "r1")
    a.pop(["r4", "r5"], pc=True)
    a.label("cb_zero")
    a.movs_i("r0", 0); a.pop(["r4", "r5"], pc=True)

    a.emit_pool()
    return a.assemble(shared)

def build_m1_s3(orig_code, ext_labels):
    """Mode 1 (Mondrian) Step 3 (0x059AC..0x05B3A, 398B)."""
    ext_pool = _scan_pool(orig_code, 0x05B54, 0x05BF4, BASE + M1_S3_START)
    a = ThumbAsm(BASE + M1_S3_START, ext_pool=ext_pool)

    # Room 2 (Top-Right, RED x=232..399, y=0..147)
    _fill(a, 232, 0, 399, 147, 0x00, 0xFF)
    # Mondrian bold BLACK frame bars (horizontal y=148..155, top vertical x=224..231)
    _fill(a, 0, 148, 399, 155, 0x00, 0x00)
    _fill(a, 224, 0, 231, 151, 0x00, 0x00)
    # Tiny RED corner marker in Room 1 (x=16..23, y=16..23)
    _fill(a, 16, 16, 23, 23, 0x00, 0xFF)

    a.ldr_lit("r4", G_STATE); a.adds_i8("r4", 0x16)
    a.ldr_sp("r5", 0x48)

    # Room 1: giant BLACK hour '10' (mode=0) @ (y=14, x=32)
    a.uxtb("r2", "r5"); a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_02D); a.bl(FN_SPRINTF)
    _text(a, 14, 32, F_CLOCK, F_16x16, 0)

    # Room 2: '12' + white dot + '29' (WHITE on RED, mode=3)
    a.ldr_sp("r2", 0x3C); a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_02D); a.bl(FN_SPRINTF)
    _text(a, 16, 256, F_32x16, F_32x32, 3)
    _fill(a, 296, 28, 303, 35, 0xFF, 0x00)
    a.ldr_sp("r2", 0x38); a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_02D); a.bl(FN_SPRINTF)
    _text(a, 16, 312, F_32x16, F_32x32, 3)
    # White hairline in Room 2 (256..375, y=58..59)
    _fill(a, 256, 58, 375, 59, 0xFF, 0x00)
    # '23℃' (WHITE on RED, mode=3) @ (y=74, x=256)
    a.ldr_lit("r0", G_DEV); a.ldrb_i("r2", "r0", 0x1C); a.subs_i8("r2", 25)
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_TEMP); a.bl(FN_SPRINTF)
    _text(a, 74, 256, F_32x16, F_32x32, 3)
    # '星期X' (WHITE on RED, mode=3) @ (y=118, x=256)
    a.lsrs_i("r0", "r5", 24); a.movs_i("r1", 3); a.muls("r0", "r1")
    a.ldr_lit("r2", S_WEEKDAY); a.adds_r("r2", "r2", "r0")
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_WEEK); a.bl(FN_SPRINTF)
    _text(a, 118, 256, F_16x8, F_16x16, 3)
    # Battery icon (WHITE on RED, mode=3) @ (y=118, x=344)
    a.ldr_sp("r2", 0x44); a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_INT); a.bl(FN_SPRINTF)
    _text(a, 118, 344, F_BAT, F_16x16, 3)

    a.b(STEP_EXIT_VA)

    # ===== Shared helper: fmt_tg_dz(r0=lunar_year) -> writes "%s%s年" into G_STRBUF =====
    a.label("fmt_tg_dz")
    a.push(["r4", "r5"], lr=True)
    a.mov("r4", "r0")
    a.movs_i("r1", 10); a.bl(FN_ROM_DIV)
    a.movs_i("r0", 3); a.muls("r1", "r0"); a.ldr_lit("r0", S_TIANGAN); a.adds_r("r5", "r0", "r1")
    a.mov("r0", "r4"); a.movs_i("r1", 12); a.bl(FN_ROM_DIV)
    a.movs_i("r0", 3); a.muls("r1", "r0"); a.ldr_lit("r0", S_DIZHI); a.adds_r("r3", "r0", "r1")
    a.mov("r2", "r5"); a.ldr_lit("r1", ext_labels["s_tg_dz"])
    a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16); a.bl(FN_SPRINTF)
    a.pop(["r4", "r5"], pc=True)

    a.emit_pool()
    return a.assemble(ext_labels)

def build_m2_s3(orig_code, ext_labels):
    """Mode 2 (Tear-Off Calendar) Step 3 split cleanly AROUND 0x04F6C..0x04F6F (G_STATE literal for Step 1 @0x04B94!):
       - Head: 0x04E26..0x04F6C (326B)
       - 0x04F6C..0x04F6F: UNTOUCHED 0x07FD0A98 (used by Step 1 LDR @0x04B94 AND reused via ext_pool!)
       - Tail: 0x04F70..0x04FB8 (72B)
    """
    ext_pool = _scan_pool(orig_code, 0x04FB8, 0x05004, BASE + M2_S3_START)
    ext_pool[G_STATE] = BASE + 0x04F6C  # reuse preserved Step 1 literal directly!

    # Tail block @ 0x04F70..0x04FB8 (72B): lunar pair + MAC/volt + wkbar + exit + tail literals
    t = ThumbAsm(BASE + M2_S3_TAIL_START, ext_pool=ext_pool)
    t.label("m2_s3_tail")
    # '冬月廿一' (x=200) + '丙午年' (x=288) @ y=70 (shared draw_lunar_pair @ 0x0544C)
    t.add_sp_to("r3", 0x58)
    t.movs_i("r0", 70); t.movs_i("r1", 200); t.ldr_lit("r2", 288)
    t.bl("draw_lunar_pair")
    # MAC + Voltage inside black header @ (y=98, x=304)
    t.bl("fmt_mac_volt")
    _text(t, 98, 304, F_8x8, F_16x16, 1)
    # Weekday header bar (y=124..136) + 2px black rule (8..391, y=139..140)
    t.bl("m2_draw_wkbar")
    t.bl(STEP_EXIT_VA)
    t.emit_pool()
    tail_b, tail_l = t.assemble(ext_labels)

    # Head block @ 0x04E26..0x04F6C (326B): shares literal pool space by using tail + preserved pool + 0x04FB8..0x05003
    # Include tail's emitted literals in head's ext_pool!
    head_ext = dict(ext_pool)
    for off in range(0, len(tail_b), 4):
        va = BASE + M2_S3_TAIL_START + off
        if va - (BASE + M2_S3_START) <= 1020 and off + 4 <= len(tail_b):
            val = struct.unpack_from("<I", tail_b, off)[0]
            if val not in head_ext and val in (F_CLOCK, F_16x16, F_16x8, F_32x16, F_32x32, F_BAT, F_8x8, S_WEEKDAY, S_FMT_WEEK, 288, ext_labels["s_mon_fmt"]):
                head_ext[val] = va

    a = ThumbAsm(BASE + M2_S3_START, ext_pool=head_ext)
    # Read time fresh
    a.ldr_lit("r0", G_TIME)
    a.ldr_i("r5", "r0", 0x30)   # year_off u16, mon0 u8, day u8
    a.ldr_i("r6", "r0", 0x34)   # hr, min, sec, wday
    a.ldr_lit("r0", 0x076C); a.adds_r("r0", "r5", "r0"); a.uxth("r0", "r0")
    a.str_sp("r0", 0x40)        # year
    a.lsrs_i("r1", "r5", 16); a.uxtb("r1", "r1"); a.adds_i3("r1", "r1", 1)
    a.str_sp("r1", 0x3C)        # month 1..12
    a.lsrs_i("r2", "r5", 24); a.str_sp("r2", 0x38)  # day 1..31
    a.str_sp("r6", 0x48)        # word2

    # Convert today -> lunar @ sp+0x58
    a.add_sp_to("r0", 0x58); a.movs_i("r1", 0); a.strh_i("r1", "r0", 4); a.str_i("r1", "r0", 0)
    a.ldr_sp("r1", 0x40); a.ldr_sp("r2", 0x3C); a.ldr_sp("r3", 0x38); a.bl(FN_LUNAR)

    # Top banner: RED left (0..175, 0..119) + 8px white seam + BLACK right (184..399, 0..119)
    _fill(a, 0, 0, 175, 119, 0x00, 0xFF)
    _fill(a, 184, 0, 399, 119, 0x00, 0x00)
    # Red dash (240..263, 17..20) + red weekday pill (280..335, 36..59)
    _fill(a, 240, 17, 263, 20, 0x00, 0xFF)
    _fill(a, 280, 36, 335, 59, 0x00, 0xFF)

    a.ldr_lit("r4", G_STATE); a.adds_i8("r4", 0x16)

    # Giant WHITE day number (120x80, mode=3) @ y=0, x=8 (2-digit) or x=48 (1-digit)
    a.ldr_sp("r2", 0x38)
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_INT); a.bl(FN_SPRINTF)
    a.movs_i("r0", 3); a.str_sp("r0", 0)
    a.movs_i("r0", 0)
    a.ldr_sp("r2", 0x38); a.cmp_i("r2", 10); a.bhs("m2_d2")
    a.movs_i("r1", 48); a.b("m2_dd")
    a.label("m2_d2"); a.movs_i("r1", 8)
    a.label("m2_dd"); a.ldr_lit("r2", F_CLOCK); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)

    # '2026' (W/B) @ (y=12, x=200)
    a.ldr_sp("r2", 0x40); a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_INT); a.bl(FN_SPRINTF)
    _text(a, 12, 200, F_16x8, F_16x16, 1)

    # Battery icon (W/B) @ (y=12, x=352)
    a.bl("calc_batt"); a.mov("r2", "r0")
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_INT); a.bl(FN_SPRINTF)
    _text(a, 12, 352, F_BAT, F_16x16, 1)

    # '12月' (W/B) @ (y=32, x=200)
    a.ldr_sp("r2", 0x3C); a.mov("r0", "r4"); a.ldr_lit("r1", ext_labels["s_mon_fmt"]); a.bl(FN_SPRINTF)
    _text(a, 32, 200, F_32x16, F_32x32, 1)

    # '星期二' (W/R) @ (y=40, x=284)
    a.lsrs_i("r0", "r6", 24); a.movs_i("r1", 3); a.muls("r0", "r1")
    a.ldr_lit("r2", S_WEEKDAY); a.adds_r("r2", "r2", "r0")
    a.mov("r0", "r4"); a.ldr_lit("r1", S_FMT_WEEK); a.bl(FN_SPRINTF)
    _text(a, 40, 284, F_16x8, F_16x16, 3)

    # Jump cleanly OVER preserved 0x04F6C..0x04F6F into tail @ 0x04F70!
    a.b(BASE + M2_S3_TAIL_START)
    a.emit_pool()
    head_b, head_l = a.assemble({**ext_labels, **tail_l})
    return head_b, head_l, tail_b, tail_l

def build_m2_lun_hdr(orig_code, shared):
    """134B at 0x0544C..0x054D2: shared draw_lunar_pair(r0=y, r1=x_lun, r2=x_tgdz, r3=lunar_ptr)."""
    ext_pool = _scan_pool(orig_code, 0x057B4, 0x05834, BASE + M2_LUN_START)
    a = ThumbAsm(BASE + M2_LUN_START, ext_pool=ext_pool)
    a.label("draw_lunar_pair")
    a.push(["r4", "r5", "r6", "r7"], lr=True); a.sub_sp(4)
    a.mov("r4", "r0"); a.mov("r5", "r1"); a.mov("r6", "r2"); a.mov("r7", "r3")
    # 1. Lunar month+day -> G_STRBUF, draw WHITE on BLACK (mode=1) @ (y=r4, x=r5)
    a.ldrb_i("r0", "r7", 0); a.ldrb_i("r2", "r7", 2); a.ldrb_i("r3", "r7", 1)
    a.movs_i("r1", 5); a.muls("r2", "r1")
    a.ldr_lit("r1", S_LUNAR_MON); a.adds_r("r2", "r1", "r2")
    a.movs_i("r1", 5); a.muls("r3", "r1"); a.ldr_lit("r1", S_LUNAR_DAY); a.adds_r("r3", "r1", "r3")
    a.cmp_i("r0", 0); a.bne("ml_lp")
    a.ldr_lit("r1", shared["s_lun_n"]); a.b("ml_lf")
    a.label("ml_lp"); a.ldr_lit("r1", shared["s_lun_l"])
    a.label("ml_lf")
    a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16); a.bl(FN_SPRINTF)
    a.movs_i("r0", 1); a.str_sp("r0", 0)
    a.mov("r0", "r4"); a.mov("r1", "r5")
    a.ldr_lit("r2", F_16x8); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)
    # 2. Tiangan+Dizhi+年 -> G_STRBUF (helper in M1_S3), draw WHITE on BLACK (mode=1) @ (y=r4, x=r6)
    a.ldrh_i("r0", "r7", 4); a.bl("fmt_tg_dz")
    a.movs_i("r0", 1); a.str_sp("r0", 0)
    a.mov("r0", "r4"); a.mov("r1", "r6")
    a.ldr_lit("r2", F_16x8); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)
    a.add_sp(4); a.pop(["r4", "r5", "r6", "r7"], pc=True)
    a.emit_pool()
    return a.assemble(shared)

def build_m2_s4(orig_code, ext_labels):
    """Mode 2 (Tear-Off Calendar) Step 4 (0x05004..0x051A6, 418B):
       Draws full dynamic 5-row (with lunar/holidays) or 6-row (clean numbers) month grid!"""
    ext_pool = _scan_pool(orig_code, 0x053E8, 0x05420, BASE + M2_S4_START)
    a = ThumbAsm(BASE + M2_S4_START, ext_pool=ext_pool)

    # Read time & compute year, mon0, days_in_month (with leap Feb!), first_wday, is_6week
    a.ldr_lit("r0", G_TIME)
    a.ldr_i("r5", "r0", 0x30)   # year_off u16, mon0 u8, day u8
    a.ldr_i("r6", "r0", 0x34)   # word2 (byte3 = wday)
    a.str_sp("r6", 0x20)        # [sp,#0x20] = word2
    a.ldr_lit("r0", 0x076C); a.adds_r("r0", "r5", "r0"); a.uxth("r0", "r0")
    a.str_sp("r0", 0x24)        # [sp,#0x24] = year
    a.lsrs_i("r1", "r5", 16); a.uxtb("r1", "r1"); a.str_sp("r1", 0x28)  # mon0
    a.lsrs_i("r2", "r5", 24); a.str_sp("r2", 0x2C)                      # today_day

    # days_in_month = month_days[mon0] + (1 if mon0==1 && (year&3)==0 else 0)
    a.ldr_lit("r3", S_MONTH_DAYS); a.ldrb_r("r3", "r3", "r1")
    a.cmp_i("r1", 1); a.bne("m2_dim_ok")
    a.movs_i("r1", 3); a.ands("r1", "r0"); a.bne("m2_dim_ok")
    a.adds_i3("r3", "r3", 1)
    a.label("m2_dim_ok"); a.str_sp("r3", 0x30)  # days_in_month

    # first_wday = (today_wday + 36 - today_day) % 7
    a.lsrs_i("r0", "r6", 24); a.adds_i8("r0", 36); a.subs_r("r0", "r0", "r2")
    a.movs_i("r1", 7); a.bl(FN_ROM_DIV); a.str_sp("r1", 0x34)  # first_wday

    # is_6week = (first_wday + days_in_month > 35) ? 1 : 0
    a.ldr_sp("r0", 0x30); a.adds_r("r0", "r0", "r1")
    a.movs_i("r2", 0); a.cmp_i("r0", 36); a.blo("m2_5w"); a.movs_i("r2", 1)
    a.label("m2_5w"); a.str_sp("r2", 0x38)

    # First, also render 1st upcoming holiday inside black banner y=94, x=200 (reuse 12x12?)
    # (Skip extra scan here to keep Step 4 comfortably inside 418B budget — 1st hol shown via red dot in grid!)
    # Loop d = 1 .. days_in_month
    a.movs_i("r4", 1)           # r4 = d (1..31)
    a.label("m2_dloop")
    a.ldr_sp("r0", 0x30); a.cmp_r("r4", "r0"); a.bls("m2_dbody"); a.b("m2_done")
    a.label("m2_dbody")

    # Feed WDT every 8 days
    a.movs_i("r0", 7); a.ands("r0", "r4"); a.bne("m2_nw")
    a.ldr_lit("r0", WDT_REG); a.movs_i("r1", 0xC8); a.strh_i("r1", "r0", 0)
    a.label("m2_nw")

    # slot = first_wday + (d - 1); row = slot/7; col = slot%7
    a.ldr_sp("r0", 0x34); a.adds_r("r0", "r0", "r4"); a.subs_i3("r0", "r0", 1)
    a.movs_i("r1", 7); a.bl(FN_ROM_DIV)  # r0 = row, r1 = col
    a.mov("r6", "r1")                    # r6 = col (0..6)
    a.movs_i("r2", 56); a.muls("r1", "r2"); a.adds_i3("r1", "r1", 0)
    a.adds_i8("r1", 8); a.str_sp("r1", 0x3C)  # cx = 8 + col*56 (exact mult of 8!)
    # cy = 144 + row*(26 if is_6week else 31)
    a.ldr_sp("r2", 0x38); a.cmp_i("r2", 0); a.bne("m2_cy6")
    a.movs_i("r2", 31); a.b("m2_cym")
    a.label("m2_cy6"); a.movs_i("r2", 26)
    a.label("m2_cym"); a.muls("r0", "r2"); a.adds_i8("r0", 144); a.str_sp("r0", 0x40)  # cy

    # Compute color mode: today -> red fill + mode=3; weekend -> mode=2; else mode=0
    a.ldr_sp("r0", 0x2C); a.cmp_r("r4", "r0"); a.bne("m2_nott")
    # TODAY: solid RED cell (cx, cy, cx+47, cy+(23 if 6w else 29))
    a.movs_i("r0", 0); a.str_sp("r0", 0)
    a.movs_i("r0", 0xFF); a.str_sp("r0", 4)
    a.ldr_sp("r0", 0x3C); a.ldr_sp("r1", 0x40)
    a.mov("r2", "r0"); a.adds_i8("r2", 47)
    a.ldr_sp("r3", 0x38); a.cmp_i("r3", 0); a.bne("m2_th6")
    a.mov("r3", "r1"); a.adds_i8("r3", 29); a.b("m2_tgo")
    a.label("m2_th6"); a.mov("r3", "r1"); a.adds_i8("r3", 23)
    a.label("m2_tgo"); a.bl("fill_rect")
    a.movs_i("r7", 3); a.b("m2_num")

    a.label("m2_nott")
    a.movs_i("r7", 0)
    a.cmp_i("r6", 0); a.beq("m2_wknd")
    a.cmp_i("r6", 6); a.bne("m2_num")
    a.label("m2_wknd"); a.movs_i("r7", 2)

    # Draw day number (18x16)
    a.label("m2_num")
    a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16)
    a.ldr_lit("r1", S_FMT_INT); a.mov("r2", "r4"); a.bl(FN_SPRINTF)
    a.str_sp("r7", 0)
    a.ldr_sp("r0", 0x40)
    a.ldr_sp("r2", 0x38); a.cmp_i("r2", 0); a.beq("m2_ny5"); a.adds_i3("r0", "r0", 3)
    a.label("m2_ny5")
    a.ldr_sp("r1", 0x3C)
    a.cmp_i("r4", 10); a.bhs("m2_nx2"); a.adds_i8("r1", 16); a.b("m2_nd")
    a.label("m2_nx2"); a.adds_i8("r1", 8)
    a.label("m2_nd"); a.ldr_lit("r2", F_18x16); a.ldr_lit("r3", F_16x16); a.bl(FN_DRAW_TEXT)

    # Skip lunar sub-row for 6-week months
    a.ldr_sp("r0", 0x38); a.cmp_i("r0", 0); a.beq("m2_lun_go"); a.b("m2_nextd")

    a.label("m2_lun_go")
    # Check holiday/solar term first
    a.mov("r0", "r4"); a.lsls_i("r0", "r0", 24)
    a.ldr_sp("r1", 0x28); a.lsls_i("r1", "r1", 16); a.orrs("r0", "r1")
    a.ldr_sp("r1", 0x24); a.ldr_lit("r2", 0x076C); a.subs_r("r1", "r1", "r2"); a.uxth("r1", "r1"); a.orrs("r0", "r1")
    a.ldr_sp("r1", 0x20); a.bl(FN_HOLIDAY)
    a.lsrs_i("r0", "r0", 8); a.uxtb("r0", "r0")
    a.cmp_i("r0", 0); a.beq("m2_nohol")
    # Holiday/solar term! Format name (skip '节'/'年' suffix for compact 12x12? fmt_hol_name fits 2-3 chars!)
    a.bl("fmt_hol_name")
    # If NOT today, draw red flag + red text
    a.cmp_i("r7", 3); a.beq("m2_lmode")
    a.movs_i("r0", 0); a.str_sp("r0", 0); a.movs_i("r0", 0xFF); a.str_sp("r0", 4)
    a.ldr_sp("r0", 0x3C); a.adds_i8("r0", 40); a.ldr_sp("r1", 0x40); a.adds_i3("r1", "r1", 4)
    a.mov("r2", "r0"); a.adds_i3("r2", "r2", 7); a.mov("r3", "r1"); a.adds_i3("r3", "r3", 5)
    a.bl("fill_rect")
    a.movs_i("r0", 2); a.b("m2_ldraw")

    a.label("m2_nohol")
    # Convert date -> lunar @ sp+0x58
    a.add_sp_to("r0", 0x58); a.movs_i("r1", 0); a.strh_i("r1", "r0", 4); a.str_i("r1", "r0", 0)
    a.ldr_sp("r1", 0x24); a.ldr_sp("r2", 0x28); a.adds_i3("r2", "r2", 1); a.uxtb("r2", "r2")
    a.mov("r3", "r4"); a.bl(FN_LUNAR)
    a.add_sp_to("r0", 0x58); a.ldrb_i("r1", "r0", 1)  # lunar_day
    a.movs_i("r3", 5)
    a.cmp_i("r1", 1); a.bne("m2_lday")
    a.ldrb_i("r1", "r0", 2); a.muls("r1", "r3"); a.ldr_lit("r2", S_LUNAR_MON); a.adds_r("r1", "r2", "r1"); a.b("m2_lcp")
    a.label("m2_lday")
    a.muls("r1", "r3"); a.ldr_lit("r2", S_LUNAR_DAY); a.adds_r("r1", "r2", "r1")
    a.label("m2_lcp")
    a.ldr_lit("r0", G_STATE); a.adds_i8("r0", 0x16); a.bl(FN_STRCPY)
    a.label("m2_lmode")
    a.movs_i("r0", 0); a.cmp_i("r7", 3); a.bne("m2_ldraw"); a.movs_i("r0", 3)

    a.label("m2_ldraw")
    a.str_sp("r0", 0)
    a.ldr_sp("r0", 0x40); a.adds_i8("r0", 18)
    a.ldr_sp("r1", 0x3C); a.adds_i8("r1", 12)
    a.ldr_lit("r2", F_12x12); a.ldr_lit("r3", F_12x12); a.bl(FN_DRAW_TEXT)

    a.label("m2_nextd")
    a.adds_i3("r4", "r4", 1); a.b("m2_dloop")

    a.label("m2_done")
    a.bl(STEP_EXIT_VA)
    a.emit_pool()
    return a.assemble(ext_labels)

def main():
    orig_full = open(FW_IN, "rb").read()
    hdr = bytearray(orig_full[:64])
    orig_code = orig_full[64:]
    code = bytearray(orig_code)

    sig, valid, flags, code_size, orig_crc = struct.unpack_from("<2sBBII", hdr, 0)
    assert sig == b"pQ" and valid == 0xAA and flags == 0x01 and code_size == 67960
    assert (zlib.crc32(orig_code) & 0xFFFFFFFF) == orig_crc
    assert orig_code[0x05BDE:0x05BE5] == "星期%s\x00".encode("gb2312")
    assert orig_code[0x05BE8:0x05BEC] == b"%dA\x00"
    assert orig_code[0x108F1:0x108F4] == b"%d\x00"
    assert orig_code[0x10904:0x10909] == b"%02d\x00"
    print(f"[OK] Verified input BWR420_V1103.img (CRC32=0x{orig_crc:08X})")

    # 1. Shared 120x80 DIN font
    glyphs, font_rle = build_split_poster_font()
    print(f"[OK] Font 120x80 RLE-1: {len(font_rle)} / {FONT_DATA_CAPACITY}B")

    # 2. Assemble all code blocks across verified windows
    cave_b, cave_l = build_cave(orig_code)
    print(f"[OK] Cave (0x0A2A4):        {len(cave_b)} / {CAVE_END - CAVE_START}B")
    hlp_b, hlp_l = build_helpers(orig_code, cave_l)
    print(f"[OK] Helpers (0x05834):     {len(hlp_b)} / {HELPERS_END - HELPERS_START}B")
    shared = {**cave_l, **hlp_l}
    m2e_b, m2e_l = build_m2_extra(orig_code, shared)
    print(f"[OK] M2_Extra (0x05338):    {len(m2e_b)} / {M2_EXTRA_END - M2_EXTRA_START}B")
    shared = {**shared, **m2e_l}
    m1s3_b, m1s3_l = build_m1_s3(orig_code, shared)
    print(f"[OK] M1_S3 (Mondrian):      {len(m1s3_b)} / {M1_S3_END - M1_S3_START}B")
    shared = {**shared, **m1s3_l}
    m2lun_b, m2lun_l = build_m2_lun_hdr(orig_code, shared)
    print(f"[OK] M2_Lun (0x0544C):      {len(m2lun_b)} / {M2_LUN_END - M2_LUN_START}B")
    shared = {**shared, **m2lun_l}
    m1s4_b, m1s4_l = build_m1_s4_and_helpers(orig_code, shared)
    print(f"[OK] M1_S4 (Mondrian):      {len(m1s4_b)} / {M1_S4_END - M1_S4_START}B")
    shared = {**shared, **m1s4_l}
    m2s3_b, m2s3_l, m2s3t_b, m2s3t_l = build_m2_s3(orig_code, shared)
    print(f"[OK] M2_S3 (0x04E26..4F6C): {len(m2s3_b)} / {M2_S3_END - M2_S3_START}B")
    print(f"[OK] M2_S3_T (0x04F70..):   {len(m2s3t_b)} / {M2_S3_TAIL_END - M2_S3_TAIL_START}B")
    m2s4_b, m2s4_l = build_m2_s4(orig_code, shared)
    print(f"[OK] M2_S4 (Tear-Off grid): {len(m2s4_b)} / {M2_S4_END - M2_S4_START}B")

    for nm, b, s, e in [
        ("CAVE", cave_b, CAVE_START, CAVE_END),
        ("HELPERS", hlp_b, HELPERS_START, HELPERS_END),
        ("M2_EXTRA", m2e_b, M2_EXTRA_START, M2_EXTRA_END),
        ("M1_S4", m1s4_b, M1_S4_START, M1_S4_END),
        ("M1_S3", m1s3_b, M1_S3_START, M1_S3_END),
        ("M2_LUN", m2lun_b, M2_LUN_START, M2_LUN_END),
        ("M2_S3", m2s3_b, M2_S3_START, M2_S3_END),
        ("M2_S3_TAIL", m2s3t_b, M2_S3_TAIL_START, M2_S3_TAIL_END),
        ("M2_S4", m2s4_b, M2_S4_START, M2_S4_END),
    ]:
        assert len(b) <= (e - s), f"{nm} overflow: {len(b)} > {e - s}"

    # 3. Apply patches
    def write_win(off_s, off_e, data):
        pad = (off_e - off_s) - len(data)
        assert pad >= 0 and pad % 2 == 0
        code[off_s:off_e] = data + struct.pack("<H", 0x46C0) * (pad // 2)

    write_win(CAVE_START, CAVE_END, cave_b)
    write_win(HELPERS_START, HELPERS_END, hlp_b)
    write_win(M2_EXTRA_START, M2_EXTRA_END, m2e_b)
    write_win(M1_S4_START, M1_S4_END, m1s4_b)
    write_win(M1_S3_START, M1_S3_END, m1s3_b)
    write_win(M2_LUN_START, M2_LUN_END, m2lun_b)
    write_win(M2_S3_START, M2_S3_END, m2s3_b)
    write_win(M2_S3_TAIL_START, M2_S3_TAIL_END, m2s3t_b)
    write_win(M2_S4_START, M2_S4_END, m2s4_b)

    # HARD ASSERTION: Step 1 literal pool entry at 0x04F6C MUST remain G_STATE (0x07FD0A98)!
    assert struct.unpack_from("<I", code, 0x04F6C)[0] == G_STATE
    assert orig_code[0x04F6C:0x04F70] == code[0x04F6C:0x04F70]

    # Redirect Mode 2 dispatch hooks (2B unconditional Thumb branch each!)
    def make_b(src_off, dst_off):
        diff = dst_off - (src_off + 4)
        assert diff % 2 == 0 and -2048 <= diff <= 2046
        return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))
    code[M2_HOOK_S3:M2_HOOK_S3 + 2] = make_b(M2_HOOK_S3, M2_S3_START)
    code[M2_HOOK_S4:M2_HOOK_S4 + 2] = make_b(M2_HOOK_S4, M2_S4_START)

    # Shared font
    code[FONT_DATA_OFF:FONT_DATA_OFF + FONT_DATA_CAPACITY] = font_rle.ljust(FONT_DATA_CAPACITY, b"\x00")
    assert code[FONT_DESC_OFF] == 0xA0 and code[FONT_DESC_OFF + 1] == 0x50
    code[FONT_DESC_OFF] = CLOCK_H

    # Recompute IEEE CRC32
    new_crc = zlib.crc32(code) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 8, new_crc)
    out_full = bytes(hdr) + bytes(code)
    assert len(out_full) == 68024

    # === MANDATORY FULL-BINARY STATIC REFERENCE AUDIT (LDR [PC] / ADR / B / Bcc / BL / PTR) ===
    patch_wins = [
        (M2_HOOK_S3, M2_HOOK_S3 + 2),
        (M2_HOOK_S4, M2_HOOK_S4 + 2),
        (M2_S3_START, M2_S3_END),
        (M2_S3_TAIL_START, M2_S3_TAIL_END),
        (M2_S4_START, M2_S4_END),
        (M2_LUN_START, M2_LUN_END),
        (M2_EXTRA_START, M2_EXTRA_END),
        (M1_S4_START, M1_S4_END),
        (HELPERS_START, HELPERS_END),
        (M1_S3_START, M1_S3_END),
        (CAVE_START, CAVE_END),
        (FONT_DATA_OFF, FONT_DATA_OFF + FONT_DATA_CAPACITY),
        (FONT_DESC_OFF, FONT_DESC_OFF + 1),
    ]
    def is_patched(off):
        return any(s <= off < e for s, e in patch_wins)

    # Only explicitly verified entry/dead-branch sites in code section (0x00000..0x0A300)
    ALLOWED_CODE_REFS = {
        ("Bcc", 0x04C62, 0x04C72), ("Bcc", 0x04C6C, 0x04C72),
        ("B",   0x04C8A, 0x04E26), ("B",   0x04CAA, 0x04E48),  # inside bypassed 0x04C74..0x04CAA
        ("Bcc", 0x04CB8, 0x04CC8), ("BL",  0x04CBC, 0x05526), ("Bcc", 0x04CC2, 0x04CC8),
        ("B",   0x04CF4, 0x04ECE), ("B",   0x04D08, 0x04EF0),  # inside bypassed 0x04CCA..0x04D0A
        # False-positive opcode bytes inside literal pools (verified 32-bit pool data, NOT code):
        ("Bcc", 0x04FF4, 0x04F48), ("Bcc", 0x053E4, 0x05338), ("Bcc", 0x053F0, 0x05384),
        ("Bcc", 0x053F8, 0x054BC), ("Bcc", 0x05400, 0x05484), ("Bcc", 0x057BC, 0x05868),
        ("Bcc", 0x057F0, 0x0576C), ("Bcc", 0x05820, 0x058A4), ("Bcc", 0x05B70, 0x05AEC),
        ("Bcc", 0x05B78, 0x05B1C), ("Bcc", 0x05BA2, 0x05B36), ("Bcc", 0x05BA8, 0x05AFC),
    }
    ALLOWED_PTRS = {0x057E8, 0x05B64, 0x0FF8C, 0x0FF90, 0x100C8}  # font descriptor pointers

    # 1. Code section scan: B, Bcc, BL, LDR [PC], ADR
    for off in range(0, 0x0A300, 2):
        if is_patched(off):
            continue
        hw = struct.unpack_from("<H", orig_code, off)[0]
        if (hw & 0xF800) == 0x4800:  # LDR Rd, [PC, #imm]
            lit = ((off + 4) & ~3) + (hw & 0xFF) * 4
            assert not is_patched(lit), f"FATAL LDR[PC] REF: 0x{off:05X} -> patched 0x{lit:05X}!"
        elif (hw & 0xF800) == 0xA000:  # ADR Rd, label
            tgt = ((off + 4) & ~3) + (hw & 0xFF) * 4
            assert not is_patched(tgt), f"FATAL ADR REF: 0x{off:05X} -> patched 0x{tgt:05X}!"
        elif (hw & 0xF800) == 0xE000:
            imm = hw & 0x7FF
            if imm >= 1024: imm -= 2048
            tgt = off + 4 + imm * 2
            if is_patched(tgt):
                assert ("B", off, tgt) in ALLOWED_CODE_REFS, f"FATAL B REF: 0x{off:05X} -> 0x{tgt:05X}!"
        elif (hw & 0xF000) == 0xD000 and (hw & 0x0F00) not in (0x0E00, 0x0F00):
            imm = hw & 0xFF
            if imm >= 128: imm -= 256
            tgt = off + 4 + imm * 2
            if is_patched(tgt):
                assert ("Bcc", off, tgt) in ALLOWED_CODE_REFS, f"FATAL Bcc REF: 0x{off:05X} -> 0x{tgt:05X}!"
        elif (hw & 0xF800) == 0xF000 and off + 4 <= len(orig_code):
            hw2 = struct.unpack_from("<H", orig_code, off + 2)[0]
            if (hw2 & 0xF800) == 0xF800:
                S=(hw>>10)&1; imm10=hw&0x3FF; J1=(hw2>>13)&1; J2=(hw2>>11)&1; imm11=hw2&0x7FF
                I1=~(J1^S)&1; I2=~(J2^S)&1
                disp=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|(imm11<<1)
                if S: disp -= (1<<25)
                tgt = off + 4 + disp
                if is_patched(tgt):
                    assert ("BL", off, tgt) in ALLOWED_CODE_REFS, f"FATAL BL REF: 0x{off:05X} -> 0x{tgt:05X}!"

    # 2. Full-image aligned 32-bit pointer scan
    for off in range(0, len(orig_code) - 4, 4):
        if is_patched(off):
            continue
        v = struct.unpack_from("<I", orig_code, off)[0]
        if BASE <= v < BASE + len(orig_code):
            t = (v - BASE) & ~1
            if is_patched(t):
                assert off in ALLOWED_PTRS, f"FATAL 32b PTR REF: @0x{off:05X} = 0x{v:08X}!"
    print("[OK] Full static ref audit passed (LDR[PC]/ADR/B/Bcc/BL/PTR: 0 unintended hits, 0x04F6C=G_STATE preserved)!")

    fw_out = os.path.join(DIST_DIR, "BWR420_V1103_MONDRIAN_TEAROFF.img")
    with open(fw_out, "wb") as f:
        f.write(out_full)
    print(f"[OK] Wrote {fw_out} ({len(out_full)}B, CRC32=0x{new_crc:08X})")

    # Whitelist byte-diff audit
    allowed = [(0x08, 0x0C)] + [(64 + s, 64 + e) for s, e in patch_wins]
    changed = []
    i = 0
    while i < len(out_full):
        if out_full[i] != orig_full[i]:
            j = i
            while j < len(out_full) and out_full[j] != orig_full[j]: j += 1
            assert any(a <= i and j <= b for a, b in allowed), f"UNEXPECTED DIFF: 0x{i:X}..0x{j:X}"
            changed.append((i, j))
            i = j
        else:
            i += 1
    tot = sum(e - s for s, e in changed)
    print(f"[OK] Byte-diff audit passed: {tot} changed bytes strictly inside whitelist!")

    # Save disassembly + diff report
    rev = {v: k for k, v in {**shared, **m1s4_l, **m1s3_l, **m2s3_l, **m2s3t_l, **m2s4_l}.items() if not k.startswith("__")}
    dis = "\n\n".join([
        "=== CAVE ===", disasm_range(code, BASE, CAVE_START, len(cave_b), rev),
        "=== HELPERS (0x05834) ===", disasm_range(code, BASE, HELPERS_START, len(hlp_b), rev),
        "=== M2_EXTRA (0x05338) ===", disasm_range(code, BASE, M2_EXTRA_START, len(m2e_b), rev),
        "=== M2_LUN (0x0544C) ===", disasm_range(code, BASE, M2_LUN_START, len(m2lun_b), rev),
        "=== M1_S3 (Mondrian) ===", disasm_range(code, BASE, M1_S3_START, len(m1s3_b), rev),
        "=== M1_S4 (Mondrian) ===", disasm_range(code, BASE, M1_S4_START, len(m1s4_b), rev),
        "=== M2_S3 (Tear-Off Head 0x04E26..0x04F6C) ===", disasm_range(code, BASE, M2_S3_START, len(m2s3_b), rev),
        "=== M2_S3_TAIL (Tear-Off Tail 0x04F70..0x04FB8) ===", disasm_range(code, BASE, M2_S3_TAIL_START, len(m2s3t_b), rev),
        "=== M2_S4 (Tear-Off Grid) ===", disasm_range(code, BASE, M2_S4_START, len(m2s4_b), rev),
    ])
    with open(os.path.join(DIST_DIR, "disasm_patch.txt"), "w", encoding="utf-8") as f:
        f.write(dis)
    rep = [
        "BWR420_V1103_MONDRIAN_TEAROFF.img — 逐字节差异审计报告 (v2: 修复 0x04F6C & 0x92)",
        "=" * 64,
        f"源固件 (只读): {FW_IN}",
        f"新固件:        {fw_out}",
        f"总大小:        {len(out_full)} 字节 (与原版一致)",
        f"原 CRC32:      0x{orig_crc:08X}",
        f"新 CRC32:      0x{new_crc:08X}",
        f"差异字节总数:  {tot} 字节 (全部落在白名单内)",
        "",
        "关键修复:",
        "  1. 严格保留 0x04F6C..0x04F6F = 0x07FD0A98 (Step 1 LDR @0x04B94 字面量池)，彻底消除 HardFault",
        "  2. fill_rect 0x92 发送条件对齐原版 draw_glyph @0x07FC2A48 (仅 UC8176 bit7==0 且 bit6==1)",
        "  3. 内置全固件 LDR[PC] / ADR / B / Bcc / BL / PTR 静态零冲突断言",
        "",
        "模块占用:",
        f"  CAVE    (0x0A2A4..0x0A2E4): {len(cave_b)} / {CAVE_END-CAVE_START}B",
        f"  HELPERS (0x05834..0x0594E): {len(hlp_b)} / {HELPERS_END-HELPERS_START}B",
        f"  M2_EXT  (0x05338..0x053B2): {len(m2e_b)} / {M2_EXTRA_END-M2_EXTRA_START}B",
        f"  M2_LUN  (0x0544C..0x054D2): {len(m2lun_b)} / {M2_LUN_END-M2_LUN_START}B",
        f"  M1_S3   (0x059AC..0x05B3A): {len(m1s3_b)} / {M1_S3_END-M1_S3_START}B",
        f"  M1_S4   (0x05526..0x05790): {len(m1s4_b)} / {M1_S4_END-M1_S4_START}B",
        f"  M2_S3   (0x04E26..0x04F6C): {len(m2s3_b)} / {M2_S3_END-M2_S3_START}B",
        f"  M2_S3_T (0x04F70..0x04FB8): {len(m2s3t_b)} / {M2_S3_TAIL_END-M2_S3_TAIL_START}B",
        f"  M2_S4   (0x05004..0x05216): {len(m2s4_b)} / {M2_S4_END-M2_S4_START}B",
        f"  FONT    (0x0F0E8..0x0FF75): {len(font_rle)} / {FONT_DATA_CAPACITY}B (b0: 160 -> 120)",
        f"  HOOK    (0x04C72, 0x04CC8): 2B x 2 跳转钩子",
        "",
        "未改动验证: 0x04F6C..0x04F6F / BLE 协议栈 / SUOTA (0x0000fef5) / ADC / SPI Flash / RTC / 模式 3 图片 0 字节变动。",
        f"关键地址: fill_rect=0x{hlp_l['fill_rect']:08X}, fmt_hol_name=0x{m1s4_l['fmt_hol_name']:08X}, calc_batt=0x{m1s4_l['calc_batt']:08X}, fmt_mac_volt=0x{m2e_l['fmt_mac_volt']:08X}, draw_lunar_pair=0x{m2lun_l['draw_lunar_pair']:08X}",
    ]
    with open(os.path.join(DIST_DIR, "diff_report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(rep) + "\n")

if __name__ == "__main__":
    main()
