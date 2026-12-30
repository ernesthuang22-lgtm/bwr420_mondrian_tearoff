"""Generate 120x80 DIN/Bahnschrift clock glyph font encoded in exact BWR420_V1103 RLE-1 format."""
from PIL import Image, ImageDraw, ImageFont

CLOCK_H = 120
CLOCK_W = 80
CLOCK_INDEX = "0123456789:"
FONT_DATA_CAPACITY = 3725  # exact bytes at payload 0x0F0E8..0x0FF75

def encode_rle1(raw_bytes: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw_bytes)
    while i < n:
        b = raw_bytes[i]
        if b in (0x00, 0xFF):
            j = i
            while j < n and raw_bytes[j] == b:
                j += 1
            ln = j - i
            out.append(b)
            if ln <= 255:
                out.append(ln)
            else:
                out.append(0)
                out.append(ln & 0xFF)
                out.append((ln >> 8) & 0xFF)
            i = j
        else:
            out.append(b)
            i += 1
    return bytes(out)

def decode_rle1(data: bytes, pos: int, n_bytes: int):
    out = bytearray()
    while len(out) < n_bytes:
        b = data[pos]; pos += 1
        if b in (0x00, 0xFF):
            ln = data[pos]; pos += 1
            if ln == 0:
                lo = data[pos]; hi = data[pos + 1]; pos += 2
                ln = lo | (hi << 8)
            out.extend([b] * ln)
        else:
            out.append(b)
    assert len(out) == n_bytes, f"decoded {len(out)} != {n_bytes}"
    return bytes(out), pos

def mat_to_raw(mat, h=CLOCK_H, w=CLOCK_W) -> bytes:
    """b3=0x0C -> horizontally mirrored vertical byte strips, MSB-first."""
    out = bytearray((w // 8) * h)
    for xb in range(w // 8):
        for y in range(h):
            val = 0
            for bit in range(8):
                rx = xb * 8 + bit
                x = (w - 1 - rx)
                if mat[y][x]:
                    val |= (0x80 >> bit)
            out[xb * h + y] = val
    return bytes(out)

def raw_to_mat(raw: bytes, h=CLOCK_H, w=CLOCK_W, b3=0x0C):
    fx = bool(b3 & 0x08)
    fy = not bool(b3 & 0x04)
    img = [[0] * w for _ in range(h)]
    for xb in range(w // 8):
        for y in range(h):
            val = raw[xb * h + y]
            for bit in range(8):
                if val & (0x80 >> bit):
                    rx = xb * 8 + bit
                    x = (w - 1 - rx) if fx else rx
                    yy = (h - 1 - y) if fy else y
                    img[yy][x] = 1
    return img

def build_split_poster_font(font_path=r"C:\Windows\Fonts\bahnschrift.ttf"):
    f = ImageFont.truetype(font_path, 160)
    f.set_variation_by_axes([700, 88])  # Bold, Condensed 88%
    tmp = Image.new("L", (260, 260), 0)
    dt = ImageDraw.Draw(tmp)
    top_min, bot_max = 999, 0
    for ch in "0123456789":
        bb = dt.textbbox((0, 0), ch, font=f)
        top_min = min(top_min, bb[1])
        bot_max = max(bot_max, bb[3])
    cap_h = 108
    x_scale = 1.08
    scale = cap_h / (bot_max - top_min)

    glyphs = {}
    for ch in "0123456789":
        im = Image.new("L", (260, 260), 0)
        dr = ImageDraw.Draw(im)
        bb = dr.textbbox((0, 0), ch, font=f)
        gw = bb[2] - bb[0]
        dr.text(((260 - gw) // 2 - bb[0], 30 - top_min), ch, fill=255, font=f)
        nw = max(1, int(round(260 * scale * x_scale)))
        nh = max(1, int(round(260 * scale)))
        rs = im.resize((nw, nh), Image.Resampling.LANCZOS)
        out = Image.new("L", (CLOCK_W, CLOCK_H), 0)
        out.paste(rs, ((CLOCK_W - nw) // 2, (CLOCK_H - cap_h) // 2 - int(round(30 * scale))))
        px = out.load()
        glyphs[ch] = [[1 if px[x, y] >= 128 else 0 for x in range(CLOCK_W)] for y in range(CLOCK_H)]

    # Compact round colon kept for compatibility with any caller referencing ':'
    col = Image.new("L", (CLOCK_W, CLOCK_H), 0)
    dc = ImageDraw.Draw(col)
    r = 7; ym = CLOCK_H // 2; gap = 22
    dc.ellipse([CLOCK_W // 2 - r, ym - gap - r, CLOCK_W // 2 + r, ym - gap + r], fill=255)
    dc.ellipse([CLOCK_W // 2 - r, ym + gap - r, CLOCK_W // 2 + r, ym + gap + r], fill=255)
    px = col.load()
    glyphs[":"] = [[1 if px[x, y] >= 128 else 0 for x in range(CLOCK_W)] for y in range(CLOCK_H)]

    encoded = b"".join(encode_rle1(mat_to_raw(glyphs[ch])) for ch in CLOCK_INDEX)
    assert len(encoded) <= FONT_DATA_CAPACITY, f"Font overflow: {len(encoded)} > {FONT_DATA_CAPACITY}"

    # Strict byte-exact round-trip check
    pos = 0
    for ch in CLOCK_INDEX:
        raw_rt, pos = decode_rle1(encoded, pos, CLOCK_H * (CLOCK_W // 8))
        assert raw_to_mat(raw_rt, CLOCK_H, CLOCK_W, 0x0C) == glyphs[ch], f"round-trip failed for '{ch}'"
    assert pos == len(encoded)
    return glyphs, encoded
