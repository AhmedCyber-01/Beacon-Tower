"""Turns the renders into the layers the dashboard loads."""

import glob
import json
import os
import sys
from multiprocessing import Pool

from PIL import Image
from tone import *

F = sys.argv[1]
OUT = sys.argv[2]
what = sys.argv[3].split(",")
os.makedirs(OUT, exist_ok=True)
C = np.array((3, -39, 8.5))
L = np.array((0, 0, 11.8))
R = np.array(
    (
        (0.9970544576644897, -0.005476187914609909, 0.07650074362754822),
        (0.0766964927315712, 0.07119039446115494, -0.9945096969604492),
        (0, 0.9974477291107178, 0.0714007094502449),
    )
)
BUOYS = [
    (-6.1, -5.2),
    (1.6, -9.4),
    (-3.0, -10.6),
    (-6.4, 1.5),
    (5.2, -8.6),
    (8.6, 4),
    (-5.0, 12),
    (6.2, 14),
    (10.4, 25),
]
WARM = np.array((1, 0.62, 0.3))
RED = np.array((1.25, 0.035, 0.05))
TOP = 0.38


def rays(w, h):
    u, v = np.meshgrid((np.arange(w) + 0.5) / w, (np.arange(h) + 0.5) / h)
    d = (
        np.stack([(u - 0.7) * 0.81818, ((0.5 - v) * 0.625 + 0.02) * 0.81818, -np.ones_like(u)], -1)
        @ R.T
    )
    return d / np.linalg.norm(d, axis=-1, keepdims=True)


def project(p):
    q = R.T @ (np.array(p) - C)
    return (q[0] / -q[2] / 0.81818 + 0.7, 0.5 - (q[1] / -q[2] / 0.81818 - 0.02) / 0.625)


def seadist(rd):
    with np.errstate(divide="ignore"):
        t = -C[2] / rd[..., 2]
    return np.where(rd[..., 2] < -1e-05, t, 100000.0)


def haze(c, rows=(0, 1)):
    h, w = c.shape[:2]
    H = int(round(h / (rows[1] - rows[0])))
    y0 = int(round(rows[0] * H))
    rd = rays(w, H)[y0 : y0 + h]
    t = seadist(rd)
    k = np.where(t < 100000.0, 1 - np.exp(-((t / 250) ** 1.6)), 0)[..., None]
    return c[..., :3] * (1 - k) + HZ * k


HZ = np.array((0.0215, 0.0295, 0.0385))


def dither(a, s=0):
    return np.clip(a + (np.random.default_rng(s).random(a.shape[:2] + (1,)) - 0.5) / 255, 0, 1)


def rgba(lin, extra_a=None):
    t = tone(lin)
    a = t.max(-1, keepdims=True)
    return np.concatenate([np.where(a > 0.004, t / np.maximum(a, 0.004), 0), a], -1)


def save(a, p, q=88, **k):
    Image.fromarray((np.clip(a, 0, 1) * 255 + 0.5).astype(np.uint8)).save(
        OUT + "/" + p, quality=q, method=6, **k
    )
    print(p, os.path.getsize(OUT + "/" + p) // 1024, "KB", flush=True)


def cut(im, bottom=None):
    a = np.clip(im[..., 3:], 0, 1)
    return np.concatenate([tone(im[..., :3] / np.maximum(a, 0.001)), a], -1)


def box(p, w, h, x0, x1, y0, y1):
    return [
        int(round(v))
        for v in (
            max(0, p[0] * w + x0 * w),
            min(w, p[0] * w + x1 * w),
            max(0, p[1] * h + y0 * h),
            min(h, p[1] * h + y1 * h),
        )
    ]


layout = {"top": TOP, "island": None, "buoys": []}
# beam
BW, BH, BN = (512, 320, 96)


def noise3(p):
    i = np.floor(p)
    f = p - i
    f = f * f * (3 - 2 * f)
    r = 0
    for k in range(8):
        o = np.array((k & 1, k >> 1 & 1, k >> 2))
        q = i + o
        h = np.modf(np.abs(np.sin(q @ np.array((127.1, 311.7, 74.7))) * 43758.5453))[0]
        r = r + h * np.prod(np.where(o, f, 1 - f), -1)
    return r


def cone(p, d):
    v = p - L
    s = v @ d
    w = 0.27 + 0.05 * np.maximum(s, 0)
    r = np.linalg.norm(v - s[..., None] * d, axis=-1) / w
    return np.where(s < 0.3, 0, np.exp(-(r**2.6) * 1.4) * w ** (-1.25))


def blur(a):
    for ax in (0, 1):
        for _ in range(3):
            a = (np.roll(a, 1, ax) + 2 * a + np.roll(a, -1, ax)) / 4
    return a


def beam(n):
    a = 2 * np.pi * n / BN
    d = np.array((np.cos(a), np.sin(a), -0.06))
    d /= np.linalg.norm(d)
    rd = rays(BW, BH)
    tm = np.minimum(seadist(rd), 240)
    t0 = (L - C) @ rd.reshape(-1, 3).T
    t0 = t0.reshape(BH, BW)
    h = np.maximum(np.linalg.norm(C + rd * t0[..., None] - L, axis=-1), 0.05)
    A = np.arctan(-t0 / h)
    B = np.arctan((tm - t0) / h)
    s = np.zeros((BH, BW))
    N = 120
    dt = (B - A) / N
    j = np.random.default_rng(7).random((BH, BW))
    for i in range(N):
        tn = np.tan(A + (i + j) * dt)
        p = C + rd * (t0 + h * tn)[..., None]
        c = cone(p, d)
        m = c > 0.002
        if m.any():
            q = p[m]
            s[m] += (
                c[m]
                * (0.68 + 0.6 * noise3(q * 0.33 + a * 0) * noise3(q * 0.9 + 5) * 2)
                * np.minimum(h * (1 + tn * tn) * dt, 5)[m]
            )
    air = blur(s) * 0.03
    P = C + rd * tm[..., None]
    g = cone(P, d) * (tm < 239)
    H = L - P
    H /= np.linalg.norm(H, axis=-1, keepdims=True)
    hv = H - rd
    hv /= np.linalg.norm(hv, axis=-1, keepdims=True)
    water = g * (0.02 + 0.9 * np.maximum(hv[..., 2], 0) ** 14)
    tc = (C - L) / np.linalg.norm(C - L)
    face = max(d @ tc, 0) ** 70
    wide = max(d @ tc, 0) ** 12
    e = np.linalg.norm(np.cross(rd, tc), axis=-1)
    fl = face * (
        0.0013 / (e * e + 0.0006)
        + 0.02 * np.exp(-np.abs(rd[..., 2] + tc[2]) * 150) * np.exp(-e * 5)
        + 0.002
    )
    lum = air * (1 - 0.985 * wide) + water * (1 - 0.95 * wide) + fl
    return rgba(lum[..., None] * np.array((1, 0.75, 0.46)) * 0.62)


def tile(cells, cols):
    h, w = cells[0].shape[:2]
    r = -(-len(cells) // cols)
    o = np.zeros((r * h, cols * w, 4))
    [
        o.__setitem__(
            (slice(i // cols * h, (i // cols + 1) * h), slice(i % cols * w, (i % cols + 1) * w)), c
        )
        for i, c in enumerate(cells)
    ]
    return o


if "beam" in what:
    with Pool(int(os.environ.get("N", "2"))) as p:
        save(dither(tile(p.map(beam, range(BN)), 8)), "beam.webp", 72, alpha_quality=80)
# still layers
if "still" in what:
    s = load(F + "/sky.exr")
    h, w = s.shape[:2]
    sky = haze(s)
    isl = load(F + "/island.exr")
    by = load(F + "/buoy.exr")
    # halo round the lantern
    rd = rays(w, h)
    tl = (L - C) / np.linalg.norm(L - C)
    e = np.linalg.norm(np.cross(rd, tl), axis=-1)
    halo = (2.2e-05 / (e * e + 0.00025) + 0.0045 * np.exp(-e * 26))[..., None] * np.array(
        (1, 0.66, 0.36)
    )
    y = np.arange(h)[:, None] / h
    # keep the rock's edge in the moving water, only the dry part goes in the cut-out
    P = rd * 0
    foot = project((0, 0, 1.0))[1]
    xs = np.arange(w)[None] / w
    dry = np.clip((project((0, -1.9, 1.0))[1] - y) / 0.02, 0, 1)[..., None] * np.ones((1, w, 1))
    c = isl.copy()
    c *= dry
    ha = rgba(halo)
    ca = cut(c)
    a = ca[..., 3:]
    A = ha[..., 3:] * (1 - 0)
    oa = A + a * (1 - A)
    rgb = (ha[..., :3] * A + ca[..., :3] * a * (1 - A)) / np.maximum(oa, 0.0001)
    full = np.concatenate([rgb, oa], -1)
    full[..., 3] = np.where(full[..., 3] < 0.006, 0, full[..., 3])
    ys, xs = np.where(c[..., 3] > 0.02)
    x0, x1, y0, y1 = (
        max(0, xs.min() - 260),
        min(w, xs.max() + 260),
        max(0, ys.min() - 150),
        ys.max() + 4,
    )
    fx = np.minimum(1, np.minimum(np.arange(w) - x0, x1 - np.arange(w)) / 160).clip(0, 1)
    fy = np.minimum(1, (np.arange(h) - y0) / 110).clip(0, 1)
    f = fx[None] * fy[:, None]
    solid = c[..., 3]
    full[..., 3] = np.maximum(full[..., 3] * f, solid)
    layout["island"] = [x0 / w, y0 / h, (x1 - x0) / w, (y1 - y0) / h]
    save(full[y0:y1, x0:x1], "island.webp", 90, alpha_quality=92)
    save(dither(tone(sky)), "sky.webp", 88)
    bc = cut(by)
    cells = []
    for x, yy in BUOYS:
        p = project((x, yy, 1.86))
        q = project((x, yy, 0))
        k = q[1] - p[1]
        X0, X1, Y0, Y1 = box(p, w, h, -0.42 * k * 0.625, 0.42 * k * 0.625, -0.17 * k, 1.22 * k)
        cell = bc[Y0:Y1, X0:X1].copy()
        n = len(cell)
        wl = q[1] * h - Y0 + 0.02 * k * h
        cell[..., 3] *= np.clip((wl - np.arange(n)) / (0.05 * k * h), 0, 1)[:, None]
        cells.append((cell, [X0 / w, Y0 / h, (X1 - X0) / w, (Y1 - Y0) / h], p, q))
    W = sum(c[0].shape[1] for c in cells)
    Hm = max(c[0].shape[0] for c in cells)
    at = np.zeros((Hm, W, 4))
    x = 0
    for (cx, cy), (c0, bx, p, q) in zip(BUOYS, cells):
        ch, cw = c0.shape[:2]
        at[:ch, x : x + cw] = c0
        layout["buoys"].append(
            {
                "at": [round(float(v), 4) for v in p],
                "body": [round(float(v), 5) for v in bx],
                "cut": [x, 0, cw, ch],
                "back": cy > 0,
                "xy": [cx, cy],
            }
        )
        x += cw
    save(at, "buoys.webp", 90)
    st = sky * (1 - by[..., 3:]) + by[..., :3]
    dr = rgba(halo)
    t = tone(st)
    t = t * (1 - dr[..., 3:]) + dr[..., :3] * dr[..., 3:]
    bm = np.asarray(Image.fromarray((beam(50) * 255).astype(np.uint8)).resize((w, h), 3)) / 255
    m = 1 - isl[..., 3:]
    t = t * (1 - bm[..., 3:] * m) + bm[..., :3] * bm[..., 3:] * m
    Image.fromarray((np.clip(t, 0, 1) * 255).astype(np.uint8)).resize((1920, 1200), 1).save(
        OUT + "/still.webp", quality=82, method=6
    )
    json.dump(layout, open(F + "/layout.json", "w"))
# buoy lights
if "glow" in what:
    lay = json.load(open(F + "/layout.json"))
    fs = sorted(glob.glob(F + "/glow/*.exr"))
    G = [load(f)[..., :3].mean(-1) for f in fs] or [np.zeros((992, 1600), np.float32)] * 16
    gh, w = G[0].shape
    h = int(w * 0.625)
    y0 = h - gh
    if len(G) >= 18:
        G = [
            G[i] if i > 1 else G[i] * (i + 0.5) / 2 + G[16 + i] * (1 - (i + 0.5) / 2)
            for i in range(16)
        ]
    CW, CH = (136, 240)
    px = [project((x, y, 1.86)) for x, y in BUOYS]
    for name, tint in (("on", WARM), ("failing", RED)):
        rows = []
        for i, (x, y) in enumerate(BUOYS):
            p = px[i]
            q = project((x, y, 0))
            k = q[1] - p[1]
            sc = min(1, CH / (3.0 * k * h))
            X0 = int(p[0] * w - CW / 2)
            Y0 = int(p[1] * h - 0.75 * k * h)
            cells = []
            xx = np.arange(CW) + X0
            yy = np.arange(CH) + Y0
            near = np.ones((CH, CW))
            for j, o in enumerate(px):
                if j != i and abs(o[0] - p[0]) * w < CW:
                    mid = (o[0] + p[0]) / 2 * w
                    near *= np.clip((mid - xx if o[0] > p[0] else xx - mid) / 10 + 0.5, 0, 1)[None]
            edge = (
                np.minimum(1, np.minimum(np.arange(CW) + 1, CW - np.arange(CW)) / 22)[None]
                * np.minimum(1, np.minimum(np.arange(CH) + 1, CH - np.arange(CH)) / 26)[:, None]
            )
            e = np.hypot(xx[None] - p[0] * w, yy[:, None] - p[1] * h) / (k * h)
            hal = (0.0016 / (e * e + 0.02) + 0.006 * np.exp(-e * 4)) * np.clip(
                1 - e / 0.72, 0, 1
            ) ** 1.5
            for g in G:
                c = np.zeros((CH, CW))
                a, b = (max(0, Y0 - y0), min(gh, Y0 - y0 + CH))
                l, r = (max(0, X0), min(w, X0 + CW))
                c[a - (Y0 - y0) : b - (Y0 - y0), l - X0 : r - X0] = g[a:b, l:r]
                cells.append(rgba(((c * near + hal * 0.8) * edge)[..., None] * tint))
            rows.append(np.concatenate(cells, 1))
            lay["buoys"][i]["glow"] = [round(v, 5) for v in (X0 / w, Y0 / h, CW / w, CH / h)]
        save(np.concatenate(rows), f"{name}.webp", 80, alpha_quality=85)
    json.dump(lay, open(F + "/layout.json", "w"))
    open(OUT + "/layout.js", "w").write(
        "// Written with the renders: where each layer sits, as fractions of the picture.\nexport default "
        + json.dumps(lay)
        + ";\n"
    )
# water loop
if "water" in what:
    fs = sorted(glob.glob(F + "/sea/*.exr"))
    n = 96
    k = len(fs) - n
    print(len(fs), "frames")
    h = load(fs[0]).shape[0]
    os.makedirs(F + "/png", exist_ok=True)

    def one(i):
        c = load(fs[i])[..., :3]
        if i < k and n + i < len(fs):
            t = (i + 0.5) / k
            t = t * t * (3 - 2 * t)
            c = c * t + load(fs[n + i])[..., :3] * (1 - t)
        png(dither(tone(haze(c, (TOP, 1))), i), F + "/png/%04d.png" % i)

    with Pool(3) as p:
        p.map(one, range(min(n, len(fs))))
