"""Reads the renders and turns linear light into screen colours."""

import numpy as np
import OpenEXR
from PIL import Image


def load(p):
    ch = OpenEXR.File(p).channels()
    k = [c for c in ch if c in ("RGB", "RGBA")]
    if k:
        return ch[k[0]].pixels.astype(np.float32)
    return np.stack([ch[c].pixels for c in "RGBA" if c in ch], -1).astype(np.float32)


def tone(c, ex=1.7):
    c = np.maximum(c[..., :3] * ex, 0)
    a = c * (2.51 * c + 0.03) / (c * (2.43 * c + 0.59) + 0.14)
    return np.clip(a, 0, 1) ** (1 / 2.2)


def png(a, p):
    Image.fromarray((a * 255 + 0.5).astype(np.uint8)).save(p)
