# -*- coding: utf-8 -*-
"""生成应急响应取证工具的炫酷风格图标 ir_icon.ico / ir_icon_512.png（仅生成用，运行时不需要）。
用法: python tests/make_icon.py   （需要 Pillow + numpy）
"""
import math
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
S = 1024


def vgrad(size, stops):
    """垂直渐变 RGBA 图。stops: [(pos(0~1), (r,g,b)), ...]"""
    h = size[1]
    ys = np.linspace(0.0, 1.0, h)
    pos = np.array([p for p, _ in stops], dtype=np.float32)
    cols = np.array([c for _, c in stops], dtype=np.float32)
    out = np.zeros((h, 3), dtype=np.float32)
    for ch in range(3):
        out[:, ch] = np.interp(ys, pos, cols[:, ch])
    arr = np.repeat(out[:, None, :], size[0], axis=1).astype(np.uint8)
    alpha = np.full((h, size[0]), 255, dtype=np.uint8)
    rgba = np.dstack([arr, alpha])
    return Image.fromarray(rgba, "RGBA")


def cubic(p0, c1, c2, p3, n=40):
    pts = []
    for i in range(1, n + 1):
        t = i / n
        a = (1 - t) ** 3
        b = 3 * (1 - t) ** 2 * t
        c = 3 * (1 - t) * t ** 2
        d = t ** 3
        x = a * p0[0] + b * c1[0] + c * c2[0] + d * p3[0]
        y = a * p0[1] + b * c1[1] + c * c2[1] + d * p3[1]
        pts.append((x, y))
    return pts


def shield_points():
    right = []
    right += cubic((512, 246), (606, 254), (684, 274), (716, 292))
    right += cubic((716, 292), (720, 434), (702, 548), (642, 648))
    right += cubic((642, 648), (592, 728), (540, 784), (512, 804))
    left = [(1024 - x, y) for (x, y) in right]
    return right + left[::-1]


def tint(mask, color):
    """把 L 掩码染成指定颜色 RGBA。"""
    rgba = Image.new("RGBA", mask.size, color + (0,))
    rgba.putalpha(mask)
    return rgba


def with_opacity(img, alpha):
    if alpha >= 1.0:
        return img
    r, g, b, a = img.split()
    a = a.point(lambda v: int(v * alpha))
    return Image.merge("RGBA", (r, g, b, a))


def build():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # 1) 圆角方形底：深蓝黑渐变
    bg = vgrad((S, S), [(0.0, (9, 15, 30)), (0.5, (13, 25, 50)), (1.0, (6, 10, 21))])
    rmask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(rmask).rounded_rectangle((36, 36, S - 36, S - 36), radius=215, fill=255)
    img.paste(bg, (0, 0), rmask)

    # 背景中心蓝色光晕
    halo = Image.new("L", (S, S), 0)
    ImageDraw.Draw(halo).ellipse((150, 120, 874, 844), fill=120)
    halo = halo.filter(ImageFilter.GaussianBlur(120))
    halo = halo.point(lambda v: int(v * 0.55))
    img.alpha_composite(tint(halo, (37, 99, 235)))

    # 背景细斜光泽
    sheen = Image.new("L", (S, S), 0)
    ds = ImageDraw.Draw(sheen)
    ds.polygon([(0, 0), (430, 0), (120, 1024), (0, 1024)], fill=26)
    sheen = sheen.filter(ImageFilter.GaussianBlur(40))
    # 只留在圆角内
    sheen = Image.fromarray(np.minimum(np.asarray(sheen), np.asarray(rmask)))
    img.alpha_composite(tint(sheen, (148, 197, 255)))

    # 2) 圆角边框（内描边）
    bd = Image.new("L", (S, S), 0)
    ImageDraw.Draw(bd).rounded_rectangle((46, 46, S - 46, S - 46), radius=205, outline=255, width=5)
    img.alpha_composite(tint(bd, (56, 104, 178)))

    # 3) 盾牌
    pts = shield_points()
    smask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(smask).polygon(pts, fill=255)

    # 3a) 描边：用内缩多边形相减，避免 PIL 粗线 joint 产生的毛刺
    from PIL import ImageChops
    cx, cy, shrink = 512.0, 545.0, 0.925
    ipts = [(cx + (x - cx) * shrink, cy + (y - cy) * shrink) for (x, y) in pts]
    imag = Image.new("L", (S, S), 0)
    ImageDraw.Draw(imag).polygon(ipts, fill=255)
    stroke = ImageChops.subtract(smask, imag)

    # 外层大光晕
    g60 = stroke.filter(ImageFilter.GaussianBlur(60)).point(lambda v: int(v * 0.70))
    img.alpha_composite(tint(g60, (34, 211, 238)))
    g26 = stroke.filter(ImageFilter.GaussianBlur(24)).point(lambda v: int(v * 0.85))
    img.alpha_composite(tint(g26, (56, 189, 248)))

    # 3b) 盾牌内部填充：深蓝渐变，略微透出背景
    inner = vgrad((S, S), [(0.15, (18, 52, 98)), (0.55, (11, 26, 52)), (0.85, (8, 16, 33))])
    img.paste(with_opacity(inner, 0.94), (0, 0), imag)
    img.paste(with_opacity(inner, 0.94), (0, 0), smask)

    # 3c) 盾牌内侧顶部高光
    hi = Image.new("L", (S, S), 0)
    ImageDraw.Draw(hi).ellipse((360, 250, 664, 500), fill=90)
    hi = hi.filter(ImageFilter.GaussianBlur(70))
    hi = Image.fromarray(np.minimum(np.asarray(hi), np.asarray(smask)))
    img.alpha_composite(with_opacity(tint(hi, (125, 220, 255)), 0.35))

    # 3d) 盾牌霓虹描边（青 → 蓝 → 紫渐变）
    edge = vgrad((S, S), [(0.0, (165, 243, 252)), (0.30, (34, 211, 238)),
                          (0.62, (59, 130, 246)), (1.0, (139, 92, 246))])
    img.paste(edge, (0, 0), stroke)

    # 4) 心电脉冲（应急信号）
    pulse_pts = [(358, 505), (432, 505), (474, 418), (520, 648), (566, 470), (610, 505), (672, 505)]
    pm = Image.new("L", (S, S), 0)
    ImageDraw.Draw(pm).line(pulse_pts, fill=255, width=30, joint="curve")
    for p in pulse_pts:
        ImageDraw.Draw(pm).ellipse((p[0] - 15, p[1] - 15, p[0] + 15, p[1] + 15), fill=255)

    # 脉冲光晕
    pg = pm.filter(ImageFilter.GaussianBlur(30)).point(lambda v: int(v * 0.95))
    img.alpha_composite(tint(pg, (103, 232, 249)))
    # 脉冲本体（白青渐变）
    pcol = vgrad((S, S), [(0.35, (240, 254, 255)), (0.66, (165, 243, 252))])
    img.paste(pcol, (0, 0), pm)

    # 5) 四角取景框（取证锁定感）
    fr = Image.new("L", (S, S), 0)
    df = ImageDraw.Draw(fr)
    L, W, inset, arm = 88, 14, 150, 90

    def bracket(x0, y0, dx, dy):
        x1, y1 = x0 + dx * arm, y0 + dy * arm
        df.line([(x1, y0), (x0, y0), (x0, y1)], fill=180, width=W, joint="curve")

    bracket(inset, inset, 1, 1)
    bracket(S - inset, inset, -1, 1)
    bracket(inset, S - inset, 1, -1)
    bracket(S - inset, S - inset, -1, -1)
    fr = fr.filter(ImageFilter.GaussianBlur(1.2))
    img.alpha_composite(tint(fr, (103, 232, 249)).point if False else tint(fr, (103, 232, 249)))

    return img


def main():
    big = build()
    png_out = ROOT / "ir_icon_512.png"
    big.resize((512, 512), Image.Resampling.LANCZOS).save(png_out)
    ico_out = ROOT / "ir_icon.ico"
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (20, 20), (16, 16)]
    big.save(ico_out, format="ICO", sizes=sizes)
    print("icon written:", ico_out, ico_out.stat().st_size, "bytes; preview:", png_out)


if __name__ == "__main__":
    main()
