"""Builds the lighthouse, rock, buoys and sea in Blender, then renders one layer per run."""

import math
import os
import random
import sys

import bpy
from mathutils import Matrix, Vector, noise

OUT = os.path.dirname(os.path.abspath(__file__)) + "/renders/"
os.makedirs(OUT, exist_ok=True)
rnd = random.Random(11)
C = (3, -39, 8.5)
R = (
    (0.9970544576644897, -0.005476187914609909, 0.07650074362754822),
    (0.0766964927315712, 0.07119039446115494, -0.9945096969604492),
    (0, 0.9974477291107178, 0.0714007094502449),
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
bpy.ops.wm.read_factory_settings(use_empty=True)
S = bpy.context.scene
col = S.collection
# materials


class M:

    def __init__(s, name):
        s.m = bpy.data.materials.new(name)
        s.m.use_nodes = True
        s.t = s.m.node_tree
        s.n = s.t.nodes
        s.n.clear()
        s.out = s.n.new("ShaderNodeOutputMaterial")
        s.b = s.n.new("ShaderNodeBsdfPrincipled")
        s.l(s.b.outputs[0], s.out.inputs[0])
        s.co = s.n.new("ShaderNodeTexCoord")

    def l(s, a, b):
        s.t.links.new(a, b)

    def set(s, **k):
        for a, v in k.items():
            s.b.inputs[a.replace("_", " ")].default_value = v
        return s

    def noise(s, scale, detail=8, rough=0.6, vec=None, stretch=None):
        t = s.n.new("ShaderNodeTexNoise")
        t.inputs["Scale"].default_value = scale
        t.inputs["Detail"].default_value = detail
        t.inputs["Roughness"].default_value = rough
        v = vec or s.co.outputs["Object"]
        if stretch:
            mp = s.n.new("ShaderNodeMapping")
            mp.inputs["Scale"].default_value = stretch
            s.l(v, mp.inputs[0])
            v = mp.outputs[0]
        s.l(v, t.inputs["Vector"])
        return t.outputs[0]

    def ramp(s, f, *stops):
        r = s.n.new("ShaderNodeValToRGB")
        e = r.color_ramp.elements
        while len(e) < len(stops):
            e.new(0.5)
        for x, (p, c) in zip(e, stops):
            x.position = p
            x.color = (*c, 1) if len(c) == 3 else c
        s.l(f, r.inputs[0])
        return r.outputs[0]

    def mix(s, f, a, b, mode="MIX"):
        x = s.n.new("ShaderNodeMix")
        x.data_type = "RGBA"
        x.blend_type = mode
        for i, v in ((0, f), (6, a), (7, b)):
            if hasattr(v, "node"):
                s.l(v, x.inputs[i])
            else:
                x.inputs[i].default_value = v if i == 0 else (*v, 1)
        return x.outputs[2]

    def math(s, op, a, b=0):
        x = s.n.new("ShaderNodeMath")
        x.operation = op
        for i, v in enumerate((a, b)):
            if hasattr(v, "node"):
                s.l(v, x.inputs[i])
            else:
                x.inputs[i].default_value = v
        return x.outputs[0]

    def z(s):
        g = s.n.new("ShaderNodeNewGeometry")
        x = s.n.new("ShaderNodeSeparateXYZ")
        s.l(g.outputs["Position"], x.inputs[0])
        return x.outputs

    def bump(s, h, strength=0.4, dist=0.05, prev=None):
        b = s.n.new("ShaderNodeBump")
        b.inputs["Strength"].default_value = strength
        b.inputs["Distance"].default_value = dist
        s.l(h, b.inputs["Height"])
        if prev:
            s.l(prev, b.inputs["Normal"])
        return b.outputs[0]


g3 = lambda v: (v, v, v)


def painted():
    m = M("painted stone")
    pos = m.z()
    ang = m.math("ARCTAN2", pos[1], pos[0])
    uv = m.n.new("ShaderNodeCombineXYZ")
    m.l(m.math("MULTIPLY", ang, 1.15), uv.inputs[0])
    m.l(pos[2], uv.inputs[1])
    br = m.n.new("ShaderNodeTexBrick")
    m.l(uv.outputs[0], br.inputs["Vector"])
    for k, v in {
        "Scale": 1,
        "Mortar Size": 0.012,
        "Mortar Smooth": 0.6,
        "Brick Width": 0.62,
        "Row Height": 0.27,
    }.items():
        br.inputs[k].default_value = v
    br.inputs["Color1"].default_value = (0.62, 0.6, 0.55, 1)
    br.inputs["Color2"].default_value = (0.52, 0.505, 0.47, 1)
    br.inputs["Mortar"].default_value = (0.3, 0.29, 0.27, 1)
    big = m.noise(1.1, 9, 0.65)
    fine = m.noise(16, 8, 0.7)
    c = m.mix(m.ramp(big, (0.38, g3(0)), (0.68, g3(1))), br.outputs["Color"], (0.36, 0.345, 0.31))
    c = m.mix(
        m.math("MULTIPLY", m.ramp(fine, (0.56, g3(0)), (0.72, g3(1))), 0.55), c, (0.23, 0.215, 0.19)
    )
    streak = m.noise(3.2, 6, 0.6, stretch=(2.2, 2.2, 0.16))
    top = m.ramp(m.math("DIVIDE", pos[2], 11), (0.45, g3(0.06)), (0.95, g3(1)))
    c = m.mix(
        m.math(
            "MULTIPLY", m.ramp(streak, (0.52, g3(0)), (0.7, g3(1))), m.math("MULTIPLY", top, 0.85)
        ),
        c,
        (0.13, 0.095, 0.065),
    )
    low = m.ramp(m.math("DIVIDE", pos[2], 11), (0.2, g3(1)), (0.42, g3(0)))
    c = m.mix(
        m.math("MULTIPLY", low, m.ramp(m.noise(2.3, 8), (0.42, g3(0)), (0.65, g3(0.8)))),
        c,
        (0.1, 0.115, 0.085),
    )
    m.l(c, m.b.inputs["Base Color"])
    m.set(Roughness=0.82)
    b = m.bump(br.outputs["Fac"], 0.7, -0.03)
    b = m.bump(fine, 0.35, 0.03, b)
    m.l(m.bump(big, 0.4, 0.08, b), m.b.inputs["Normal"])
    return m.m


def iron(name="iron", c=(0.018, 0.021, 0.024), rust=0.5):
    m = M(name)
    n = m.noise(7, 8, 0.7)
    m.l(
        m.mix(
            m.math("MULTIPLY", m.ramp(n, (0.56, g3(0)), (0.7, g3(1))), rust), c, (0.1, 0.036, 0.015)
        ),
        m.b.inputs["Base Color"],
    )
    m.l(m.ramp(n, (0.3, g3(0.3)), (0.7, g3(0.75))), m.b.inputs["Roughness"])
    m.set(Metallic=0.65)
    m.l(m.bump(m.noise(40), 0.15, 0.01), m.b.inputs["Normal"])
    return m.m


def rockm():
    m = M("rock")
    pos = m.z()
    n = m.noise(1.3, 14, 0.68)
    f = m.noise(9, 10, 0.72)
    c = m.ramp(
        n, (0.3, (0.028, 0.028, 0.03)), (0.5, (0.085, 0.08, 0.075)), (0.72, (0.19, 0.175, 0.155))
    )
    c = m.mix(
        m.math("MULTIPLY", m.ramp(f, (0.5, g3(0)), (0.7, g3(1))), 0.5), c, (0.03, 0.032, 0.034)
    )
    lich = m.math(
        "MULTIPLY",
        m.ramp(m.noise(3.1, 9, 0.7), (0.57, g3(0)), (0.66, g3(0.7))),
        m.ramp(pos[2], (0.35, g3(0)), (0.9, g3(1))),
    )
    c = m.mix(lich, c, (0.2, 0.19, 0.1))
    wet = m.ramp(m.math("ADD", pos[2], m.math("MULTIPLY", n, 0.5)), (0.42, g3(1)), (0.85, g3(0)))
    c = m.mix(m.math("MULTIPLY", wet, 0.75), c, (0.012, 0.016, 0.015))
    m.l(c, m.b.inputs["Base Color"])
    m.l(m.mix(wet, g3(0.88), g3(0.2)), m.b.inputs["Roughness"])
    m.l(m.bump(f, 0.9, 0.07, m.bump(n, 0.8, 0.25)), m.b.inputs["Normal"])
    return m.m


def plain(name, c, **k):
    m = M(name)
    m.b.inputs["Base Color"].default_value = (*c, 1)
    return m.set(**k).m


def emit(name, c, s):
    m = M(name)
    m.b.inputs["Base Color"].default_value = (0, 0, 0, 1)
    m.b.inputs["Emission Color"].default_value = (*c, 1)
    m.b.inputs["Emission Strength"].default_value = s
    return m.m


def windowm():
    m = M("window glow")
    n = m.noise(3.5, 3)
    m.b.inputs["Base Color"].default_value = (0.02, 0.02, 0.02, 1)
    m.set(Roughness=0.05)
    m.l(m.ramp(n, (0.3, (1, 0.42, 0.12)), (0.7, (1, 0.66, 0.3))), m.b.inputs["Emission Color"])
    m.b.inputs["Emission Strength"].default_value = 5.5
    return m.m


def waterm():
    m = M("sea")
    m.set(Roughness=0.07, IOR=1.333, Metallic=0)
    m.b.inputs["Base Color"].default_value = (0.004, 0.0095, 0.013, 1)
    pos = m.z()
    W = m.n.new("ShaderNodeTexNoise")
    W.noise_dimensions = "4D"
    W.inputs["Scale"].default_value = 3.2
    W.inputs["Detail"].default_value = 5
    g = m.n.new("ShaderNodeNewGeometry")
    m.l(g.outputs["Position"], W.inputs["Vector"])
    W.inputs["W"].default_value = 0
    W.inputs["W"].keyframe_insert("default_value", frame=1)
    W.inputs["W"].default_value = 6
    W.inputs["W"].keyframe_insert("default_value", frame=241)
    for fc in curves(m.t):
        for k in fc.keyframe_points:
            k.interpolation = "LINEAR"
    m.l(m.bump(W.outputs[0], 0.35, 0.06), m.b.inputs["Normal"])
    # broken foam where the water meets the rock
    x = m.math("SUBTRACT", pos[0], 0.9)
    y = m.math("MULTIPLY", pos[1], 1.12)
    r = m.math("SQRT", m.math("ADD", m.math("MULTIPLY", x, x), m.math("MULTIPLY", y, y)))
    foam = m.math(
        "MULTIPLY",
        m.ramp(m.math("DIVIDE", r, 8), (0.6, g3(1)), (0.8, g3(0))),
        m.ramp(W.outputs[0], (0.53, g3(0)), (0.63, g3(1))),
    )
    m.l(
        m.mix(m.math("MULTIPLY", foam, 0.45), (0.004, 0.0095, 0.013), (0.4, 0.44, 0.46)),
        m.b.inputs["Base Color"],
    )
    m.l(m.mix(foam, g3(0.07), g3(0.7)), m.b.inputs["Roughness"])
    return m.m


def curves(idb):
    a = idb.animation_data.action
    if hasattr(a, "fcurves"):
        return list(a.fcurves)
    return [f for L in a.layers for s in L.strips for b in s.channelbags for f in b.fcurves]


PAINT, IRON, ROCK, WIN = (painted(), iron(), rockm(), windowm())
ROOF = iron("roof", (0.03, 0.045, 0.045), 0.35)
GLASS = plain("glass", (1, 1, 1), Roughness=0.02, Transmission_Weight=1, IOR=1.45)
PANE = plain("pane", (0.9, 0.95, 1), Roughness=0.03, Transmission_Weight=1, IOR=1.02)
LAMP = emit("lamp", (1, 0.74, 0.42), 42)
BULB = plain("bulb", (0.75, 0.8, 0.8), Roughness=0.12, Transmission_Weight=0.55, IOR=1.4)
WOOD = plain("door", (0.045, 0.016, 0.012), Roughness=0.6)
STONE = plain("sill", (0.3, 0.29, 0.27), Roughness=0.85)
BUOYP = iron("buoy paint", (0.09, 0.012, 0.01), 0.6)
# geometry
PART = "island"


def add(name, me, mat, loc=(0, 0, 0), rot=(0, 0, 0), smooth=True):
    o = bpy.data.objects.new(name, me)
    col.objects.link(o)
    o.location = loc
    o.rotation_euler = rot
    if mat:
        me.materials.append(mat)
    if smooth:
        me.shade_smooth()
    o["part"] = PART
    return o


def mesh(v, f):
    m = bpy.data.meshes.new("m")
    m.from_pydata(v, [], f)
    m.update()
    return m


def lathe(p, n=128, name="lathe", mat=None, loc=(0, 0, 0), smooth=True):
    v = [
        (r * math.cos(a), r * math.sin(a), z)
        for r, z in p
        for a in (2 * math.pi * i / n for i in range(n))
    ]
    f = [
        (j * n + i, j * n + (i + 1) % n, (j + 1) * n + (i + 1) % n, (j + 1) * n + i)
        for j in range(len(p) - 1)
        for i in range(n)
    ]
    o = add(name, mesh(v, f), mat, loc, smooth=smooth)
    if smooth:
        e = o.modifiers.new("e", "EDGE_SPLIT")
        e.split_angle = math.radians(35)
    return o


def box(sx, sy, sz, mat, loc, rot=(0, 0, 0), bev=0.01):
    x, y, z = (sx / 2, sy / 2, sz / 2)
    o = add(
        "box",
        mesh(
            [(a * x, b * y, c * z) for a in (-1, 1) for b in (-1, 1) for c in (-1, 1)],
            [(0, 1, 3, 2), (4, 6, 7, 5), (0, 4, 5, 1), (2, 3, 7, 6), (0, 2, 6, 4), (1, 5, 7, 3)],
        ),
        mat,
        loc,
        rot,
        False,
    )
    if bev:
        b = o.modifiers.new("b", "BEVEL")
        b.width = bev
        b.segments = 2
    return o


def rod(a, b, r, mat, n=10):
    a, b = (Vector(a), Vector(b))
    d = b - a
    v = [
        (r * math.cos(2 * math.pi * i / n), r * math.sin(2 * math.pi * i / n), z)
        for z in (0, d.length)
        for i in range(n)
    ]
    o = add(
        "rod",
        mesh(
            v,
            [(i, (i + 1) % n, n + (i + 1) % n, n + i) for i in range(n)]
            + [tuple(range(n))[::-1], tuple(range(n, 2 * n))],
        ),
        mat,
        a,
    )
    o.rotation_mode = "QUATERNION"
    o.rotation_quaternion = d.to_track_quat("Z", "Y")
    return o


def ring(R0, r, z, mat, loc=(0, 0), n=96):
    p = [
        (R0 + r * math.cos(t), z + r * math.sin(t))
        for t in (2 * math.pi * i / 10 for i in range(11))
    ]
    return lathe(p, n, "ring", mat, (*loc, 0))


def ball(r, loc, mat, sq=1):
    return lathe(
        [
            (max(0.0001, r * math.sin(math.pi * i / 24)), -r * sq * math.cos(math.pi * i / 24))
            for i in range(25)
        ],
        48,
        "ball",
        mat,
        loc,
    )


# tower
prof = [(1.86, 0.9), (1.86, 2.2), (1.8, 2.3), (1.62, 2.36), (1.6, 2.44), (1.36, 2.5)]
for i in range(41):
    t = i / 40
    prof.append((1.32 - 0.47 * t + 0.06 * (1 - t) ** 6, 2.5 + 7.6 * t))
prof += [
    (0.92, 10.12),
    (0.92, 10.24),
    (0.86, 10.28),
    (0.9, 10.4),
    (1.04, 10.6),
    (1.2, 10.72),
    (1.2, 10.78),
    (0.01, 10.78),
]
lathe(prof, 192, "tower", PAINT)


def rad(z):
    t = (z - 2.5) / 7.6
    return 1.32 - 0.47 * t


def face(a, z, d):
    return (math.sin(a) * (rad(z) + d), -math.cos(a) * (rad(z) + d), z)


A0 = 0.04
for a, zs in ((A0, (4.45, 6.6, 8.75)), (A0 + 2.1, (5.5, 7.7)), (A0 - 1.25, (5.5, 7.7))):
    for z in zs:
        f = lambda x, dz, d: (
            face(a, z, d)[0] + math.cos(a) * x,
            face(a, z, d)[1] + math.sin(a) * x,
            z + dz,
        )
        box(0.36, 0.1, 0.62, STONE, f(0, 0, -0.005), (0, 0, a))
        box(0.25, 0.1, 0.5, WIN, f(0, 0, 0.012), (0, 0, a), 0.0)
        box(0.025, 0.05, 0.5, IRON, f(0, 0, 0.05), (0, 0, a), 0.004)
        for dz in (-0.09, 0.09):
            box(0.25, 0.05, 0.02, IRON, f(0, dz, 0.05), (0, 0, a), 0.004)
        for x in (-0.155, 0.155):
            box(0.06, 0.12, 0.62, STONE, f(x, 0, 0.035), (0, 0, a))
        box(0.5, 0.24, 0.075, STONE, f(0, -0.35, 0.04), (0, 0, a))
        box(0.46, 0.2, 0.1, STONE, f(0, 0.35, 0.03), (0, 0, a))
z = 3.0
box(0.66, 0.16, 1.2, STONE, (A0 * 1.3, -rad(3) - 0.0, 3.05), (0, 0, A0))
box(0.5, 0.14, 1.04, WOOD, (A0 * 1.3, -rad(3) - 0.03, 3.0), (0, 0, A0))
for x in (-0.17, 0, 0.17):
    box(0.012, 0.02, 1.02, IRON, (A0 * 1.3 + x, -rad(3) - 0.105, 3.0), (0, 0, A0), 0.002)
ball(0.03, (A0 * 1.3 + 0.17, -rad(3) - 0.13, 3.0), IRON)
box(0.8, 0.34, 0.09, STONE, (A0 * 1.3, -rad(3) - 0.06, 3.7), (0, 0, A0))
rod((0.05, -1.55, 3.95), (0.05, -1.28, 3.98), 0.02, IRON)
ball(0.07, (0.05, -1.56, 3.88), WIN)
for i in range(7):
    box(
        0.95 - 0.0 * i, 0.3, 0.2, STONE, (0.1, -1.62 - 0.27 * i, 2.36 - 0.2 * i), (0, 0, 0.02), 0.02
    )
# gallery
lathe(
    [(0.01, 10.78), (1.42, 10.78), (1.46, 10.81), (1.46, 10.87), (1.42, 10.9), (0.01, 10.9)],
    128,
    "deck",
    IRON,
)
for i in range(16):
    a = 2 * math.pi * i / 16
    c, s = (math.cos(a), math.sin(a))
    rod((0.9 * c, 0.9 * s, 10.3), (1.36 * c, 1.36 * s, 10.77), 0.03, IRON)
    rod((1.0 * c, 1.0 * s, 10.77), (1.38 * c, 1.38 * s, 10.77), 0.025, IRON)
for i in range(32):
    a = 2 * math.pi * i / 32
    c, s = (1.38 * math.cos(a), 1.38 * math.sin(a))
    rod((c, s, 10.9), (c, s, 11.42), 0.018 if i % 4 else 0.028, IRON)
    if i % 4 == 0:
        ball(0.042, (c, s, 11.45), IRON)
for zz, r in ((11.06, 0.011), (11.2, 0.011), (11.42, 0.024)):
    ring(1.38, r, zz, IRON)
# lantern
lathe(
    [
        (0.78, 10.9),
        (0.8, 10.95),
        (0.78, 11.0),
        (0.78, 11.18),
        (0.82, 11.2),
        (0.82, 11.25),
        (0.7, 11.26),
    ],
    96,
    "curb",
    IRON,
)
G0, G1 = (11.25, 12.42)
for i in range(12):
    a = 2 * math.pi * i / 12
    b = 2 * math.pi * (i + 1) / 12
    c, s, c2, s2 = (0.76 * math.cos(a), 0.76 * math.sin(a), 0.76 * math.cos(b), 0.76 * math.sin(b))
    rod((c, s, G0), (c, s, G1), 0.02, IRON)
    for h in (0.33, 0.66):
        rod((c, s, G0 + (G1 - G0) * h), (c2, s2, G0 + (G1 - G0) * h), 0.011, IRON)
    k = 0.985
    add(
        "pane",
        mesh(
            [(c * k, s * k, G0), (c2 * k, s2 * k, G0), (c2 * k, s2 * k, G1), (c * k, s * k, G1)],
            [(0, 1, 2, 3)],
        ),
        PANE,
        smooth=False,
    ).visible_shadow = False
# fresnel lens: stacked prisms around a lamp
for i in range(-7, 8):
    h = 11.8 + i * 0.066
    r = 0.43 * math.sqrt(max(0.05, 1 - (i / 8.6) ** 2))
    lathe(
        [
            (r - 0.05, h - 0.028),
            (r + 0.028, h - 0.02 + 0.006 * i / 7),
            (r + 0.03, h + 0.012 + 0.006 * i / 7),
            (r - 0.05, h + 0.028),
            (r - 0.05, h - 0.028),
        ],
        96,
        "prism",
        GLASS,
    ).visible_shadow = False
lathe(
    [(0.01, 11.62), (0.085, 11.64), (0.11, 11.8), (0.085, 11.98), (0.01, 12.0)], 32, "mantle", LAMP
)
for i in range(4):
    a = math.pi / 4 + i * math.pi / 2
    rod(
        (0.47 * math.cos(a), 0.47 * math.sin(a), 11.27),
        (0.47 * math.cos(a), 0.47 * math.sin(a), 12.34),
        0.014,
        IRON,
    )
lathe([(0.01, 11.1), (0.3, 11.1), (0.36, 11.26), (0.2, 11.3), (0.01, 11.3)], 48, "pedestal", IRON)
# roof
lathe(
    [
        (0.74, 12.4),
        (1.0, 12.4),
        (1.04, 12.45),
        (1.0, 12.5),
        (0.9, 12.56),
        (0.62, 12.84),
        (0.36, 13.12),
        (0.17, 13.32),
        (0.13, 13.4),
        (0.0101, 13.4),
    ],
    128,
    "roof",
    ROOF,
)
for i in range(16):
    a = 2 * math.pi * i / 16
    c, s = (math.cos(a), math.sin(a))
    rod((0.98 * c, 0.98 * s, 12.52), (0.16 * c, 0.16 * s, 13.34), 0.013, ROOF, 6)
ball(0.155, (0, 0, 13.5), ROOF)
lathe([(0.1, 13.36), (0.13, 13.42), (0.06, 13.46)], 32, "neck", ROOF)
rod((0, 0, 13.6), (0, 0, 14.5), 0.014, IRON)
ball(0.045, (0, 0, 14.5), IRON)
rod((-0.22, 0, 14.15), (0.26, 0, 14.15), 0.01, IRON)
box(0.13, 0.01, 0.1, IRON, (-0.24, 0, 14.15), bev=0)
# rock: ridged noise over a grid, denser near the water line


def height(x, y):
    X = (x - 0.9) / 5.9
    Y = y / 4.7
    q = Vector((x * 0.42, y * 0.42, 3.1))
    w = noise.noise(q) * 0.32 + noise.noise(q * 2.3) * 0.14
    d = math.hypot(X, Y) + w
    b = max(-1.6, 1.95 * (1 - d**2.1))
    rid = sum(
        (1 - abs(noise.noise(Vector((x, y * 1.25, 9.7)) * (0.75 * 2.07**k))) * 2.0) * 0.42 * 0.52**k
        for k in range(6)
    )
    cel = noise.voronoi(Vector((x * 0.85, y * 1.05, b * 0.6)))[0]
    crack = min(1, (cel[1] - cel[0]) * 5)
    h = b * 0.86 + rid * 0.62 - 0.5 + (crack - 1) * 0.16
    c = math.hypot(x, y)
    pad = 1.35
    k = min(1, max(0, (c - 1.75) / 1.5))
    k = k * k * (3 - 2 * k)
    return pad * (1 - k) + h * k


def rock():
    n = 620
    x0, x1, y0, y1 = (-7, 9.5, -7, 7)
    v = []
    f = []
    for j in range(n):
        y = y0 + (y1 - y0) * j / (n - 1)
        for i in range(n):
            x = x0 + (x1 - x0) * i / (n - 1)
            h = height(x, y)
            v.append(
                (
                    x + noise.noise(Vector((x * 1.7, y * 1.7, h * 2))) * 0.16,
                    y + noise.noise(Vector((x * 1.7 + 9, y * 1.7, h * 2))) * 0.16,
                    h,
                )
            )
    for j in range(n - 1):
        f += [
            (j * n + i, j * n + i + 1, (j + 1) * n + i + 1, (j + 1) * n + i)
            for i in range(n - 1)
            if max(v[j * n + i][2], v[(j + 1) * n + i + 1][2]) > -0.9
        ]
    add("rock", mesh(v, f), ROCK, (0, 0, 0.12))


rock()
for k in range(26):
    a = rnd.random() * 6.28
    r = 4.6 + rnd.random() * 1.7
    x, y = (0.9 + r * math.cos(a) * 1.15, r * math.sin(a) * 0.88)
    if min(math.hypot(x - b[0], y - b[1]) for b in BUOYS) < 1.2:
        continue
    s = 0.18 + rnd.random() ** 2 * 0.55
    vv = []
    n = 20
    b = ball(1, (x, y, 0.02), ROCK, 0.6)
    b.scale = (s, s * 0.8, s * 0.8)
    b.rotation_euler = (rnd.random(), rnd.random(), a)
    for p in b.data.vertices:
        p.co *= (
            1
            + 0.55 * noise.noise(p.co * 1.6 + Vector((k, 0, 0)))
            + 0.2 * noise.noise(p.co * 4 + Vector((k, 0, 0)))
        )
# buoys
PART = "buoy"
for bi, (x, y) in enumerate(BUOYS):
    T = lambda p: (x + p[0], y + p[1], p[2])
    lathe(
        [
            (0.01, -0.3),
            (0.42, -0.3),
            (0.5, -0.2),
            (0.5, 0.24),
            (0.53, 0.26),
            (0.53, 0.34),
            (0.5, 0.36),
            (0.47, 0.42),
            (0.01, 0.44),
        ],
        64,
        "hull",
        BUOYP,
        (x, y, 0),
    )
    ring(0.51, 0.022, 0.12, IRON, (x, y), 64)
    for i in range(12):
        a = i * math.pi / 6
        ball(0.018, T((0.49 * math.cos(a), 0.49 * math.sin(a), 0.4)), IRON)
    P = []
    for i in range(4):
        a = math.pi / 4 + i * math.pi / 2 + bi * 0.3
        c, s = (math.cos(a), math.sin(a))
        P.append((c, s))
        rod(T((0.36 * c, 0.36 * s, 0.42)), T((0.2 * c, 0.2 * s, 1.56)), 0.021, IRON)
    for i in range(4):
        p, q = (P[i], P[(i + 1) % 4])
        at = lambda p, t: T((p[0] * (0.36 - 0.16 * t), p[1] * (0.36 - 0.16 * t), 0.42 + 1.14 * t))
        for t0, t1 in ((0, 0.5), (0.5, 1)):
            rod(at(p, t0), at(q, t1), 0.009, IRON, 6)
            rod(at(q, t0), at(p, t1), 0.009, IRON, 6)
        rod(at(p, 0.5), at(q, 0.5), 0.012, IRON, 6)
    lathe(
        [(0.01, 1.55), (0.27, 1.55), (0.29, 1.57), (0.29, 1.61), (0.01, 1.62)],
        48,
        "plate",
        IRON,
        (x, y, 0),
    )
    lathe([(0.1, 1.61), (0.12, 1.66), (0.13, 1.7), (0.1, 1.72)], 32, "base", IRON, (x, y, 0))
    ball(0.17, (x, y, 1.86), BULB)
    for i in range(4):
        a = i * math.pi / 2 + bi * 0.3
        rod(
            T((0.19 * math.cos(a), 0.19 * math.sin(a), 1.62)),
            T((0.19 * math.cos(a), 0.19 * math.sin(a), 2.03)),
            0.009,
            IRON,
            6,
        )
    ring(0.19, 0.009, 1.86, IRON, (x, y), 40)
    ring(0.19, 0.012, 2.03, IRON, (x, y), 40)
    for i in range(2):
        a = i * math.pi / 2 + bi * 0.3
        rod(
            T((0.19 * math.cos(a), 0.19 * math.sin(a), 2.03)),
            T((-0.19 * math.cos(a), -0.19 * math.sin(a), 2.03)),
            0.009,
            IRON,
            6,
        )
PART = "sea"
# sea: a detailed ocean patch near the camera, tiled out to the horizon
me = bpy.data.meshes.new("sea")
sea = bpy.data.objects.new("sea", me)
col.objects.link(sea)
me.materials.append(waterm())
o = sea.modifiers.new("o", "OCEAN")
o.geometry_mode = "GENERATE"
o.repeat_x = o.repeat_y = 7
o.resolution = o.viewport_resolution = int(os.environ.get("SEA", "13"))
o.spatial_size = 46
o.size = 1.0
o.wave_scale = 0.42
o.choppiness = 1.15
o.wind_velocity = 6.5
o.wave_alignment = 0.35
o.wave_direction = 0.7
o.wave_scale_min = 0.02
o.random_seed = 4
o.depth = 60
o.time = 2
o.keyframe_insert("time", frame=1)
o.time = 2 + 10 * 1.0
o.keyframe_insert("time", frame=241)
for fc in curves(sea):
    for k in fc.keyframe_points:
        k.interpolation = "LINEAR"
dg = bpy.context.evaluated_depsgraph_get()
bb = [Vector(c) for c in sea.evaluated_get(dg).bound_box]
lo = [min(v[i] for v in bb) for i in range(3)]
hi = [max(v[i] for v in bb) for i in range(3)]
print("SEA", lo, hi)
sea.location = (-(lo[0] + hi[0]) / 2 - 32, -lo[1] - 42, -0.12)
far = add(
    "far",
    mesh(
        [(-3000, 240, -0.3), (3000, 240, -0.3), (3000, 6000, -0.3), (-3000, 6000, -0.3)],
        [(0, 1, 2, 3)],
    ),
    me.materials[0],
    smooth=False,
)
# sky
w = bpy.data.worlds.new("w")
S.world = w
w.use_nodes = True
t = w.node_tree
N = t.nodes
N.clear()
L = t.links.new
k = M.__new__(M)
k.t = t
k.n = N
k.co = N.new("ShaderNodeTexCoord")
gen = k.co.outputs["Generated"]
sx = N.new("ShaderNodeSeparateXYZ")
L(gen, sx.inputs[0])
z = sx.outputs[2]
sky = k.ramp(
    z,
    (0, (0.026, 0.036, 0.047)),
    (0.045, (0.015, 0.023, 0.034)),
    (0.2, (0.0055, 0.009, 0.016)),
    (0.6, (0.002, 0.0035, 0.0075)),
)
mp = N.new("ShaderNodeMapping")
mp.inputs["Scale"].default_value = (1.4, 1.4, 6.5)
L(gen, mp.inputs[0])
cl = k.ramp(k.noise(2.0, 12, 0.58, mp.outputs[0]), (0.44, g3(0)), (0.72, g3(1)))
lowc = k.ramp(z, (0, g3(0.5)), (0.12, g3(1)), (0.6, g3(0.35)))
sky = k.mix(k.math("MULTIPLY", cl, lowc), sky, (0.026, 0.033, 0.043))
v = N.new("ShaderNodeTexVoronoi")
v.inputs["Scale"].default_value = 210
L(gen, v.inputs["Vector"])
st = k.ramp(v.outputs["Distance"], (0.0, g3(1)), (0.055, g3(0)))
hue = N.new("ShaderNodeSeparateColor")
L(v.outputs["Color"], hue.inputs[0])
br = k.math("POWER", hue.outputs[0], 7)
st = k.math(
    "MULTIPLY", k.math("MULTIPLY", st, br), k.math("SUBTRACT", 1, k.math("MULTIPLY", cl, 1.0))
)
st = k.math("MULTIPLY", st, k.ramp(z, (0.03, g3(0)), (0.2, g3(1))))
sky = k.mix(1, sky, k.mix(k.math("MULTIPLY", st, 1), (0, 0, 0), (1.5, 1.65, 1.9)), "ADD")
bg = N.new("ShaderNodeBackground")
L(sky, bg.inputs[0])
bg.inputs[1].default_value = 1
wo = N.new("ShaderNodeOutputWorld")
L(bg.outputs[0], wo.inputs[0])


def light(kind, name, e, c, loc, rot=None, **kw):
    d = bpy.data.lights.new(name, kind)
    d.energy = e
    d.color = c
    for a, b in kw.items():
        setattr(d, a, b)
    ob = bpy.data.objects.new(name, d)
    col.objects.link(ob)
    ob.location = loc
    if rot is not None:
        ob.rotation_mode = "QUATERNION"
        ob.rotation_quaternion = Vector(rot).to_track_quat("-Z", "Y")
    return ob


light("SUN", "moon", 0.62, (0.62, 0.76, 1), (0, 0, 0), (0.75, 0.62, -0.62), angle=0.02)
light("SUN", "moon rim", 0.5, (0.6, 0.76, 1), (0, 0, 0), (-0.85, -0.6, -0.5), angle=0.03)
light("POINT", "lantern", 120, (1, 0.68, 0.36), (0, 0, 11.8), shadow_soft_size=0.12)
light("POINT", "porch", 5, (1, 0.55, 0.24), (0.05, -1.68, 3.8), shadow_soft_size=0.06)
# camera
cd = bpy.data.cameras.new("c")
cam = bpy.data.objects.new("c", cd)
col.objects.link(cam)
S.camera = cam
cam.matrix_world = Matrix([[*R[i], C[i]] for i in range(3)] + [[0, 0, 0, 1]])
cd.sensor_fit = "HORIZONTAL"
cd.sensor_width = 36
cd.lens = 36 / 0.81818
cd.shift_x = -0.2
cd.shift_y = 0.02
cd.clip_end = 9000
r = S.render
r.engine = "CYCLES"
cy = S.cycles
cy.device = "CPU"
cy.use_denoising = True
cy.denoiser = "OPENIMAGEDENOISE"
cy.use_adaptive_sampling = True
cy.adaptive_threshold = 0.015
cy.max_bounces = 8
cy.transmission_bounces = 8
cy.transparent_max_bounces = 8
cy.caustics_reflective = False
cy.caustics_refractive = False
cy.sample_clamp_indirect = 4
r.use_persistent_data = True
cy.denoising_prefilter = "FAST"
r.image_settings.file_format = "OPEN_EXR"
r.image_settings.color_depth = "16"


def shot(path, w, h, spp, frame=1, border=None):
    r.resolution_x, r.resolution_y, r.resolution_percentage = (w, h, 100)
    cy.samples = spp
    S.frame_set(frame)
    r.use_border = r.use_crop_to_border = bool(border)
    if border:
        r.border_min_x, r.border_max_x, r.border_min_y, r.border_max_y = border
    r.filepath = OUT + path
    bpy.ops.render.render(write_still=True)


def named(p):
    return [o for o in col.objects if o.get("part") == p]


MODE = sys.argv[1]
W = int(sys.argv[2])
H = int(W * 0.625)
SPP = int(sys.argv[3])
if MODE == "test":
    shot("test.exr", W, H, SPP)
if MODE == "solo":
    what = sys.argv[4]
    r.film_transparent = True
    cy.film_transparent_glass = True
    r.image_settings.color_mode = "RGBA"
    for o in col.objects:
        if o.type == "MESH" and (
            o.name.startswith(("sea", "far")) or (o.get("part") == "buoy") != (what == "buoy")
        ):
            o.visible_camera = False
    shot(what + ".exr", W, H, SPP)
if MODE == "sky":
    for o in named("buoy"):
        o.visible_camera = False
    shot("sky.exr", W, H, SPP)
if MODE == "glow":
    w.node_tree.nodes["Background"].inputs[1].default_value = 0
    for o in col.objects:
        if o.type == "LIGHT":
            o.hide_render = True
    for m in (WIN, LAMP):
        m.node_tree.nodes["Principled BSDF"].inputs["Emission Strength"].default_value = 0
    BULB.node_tree.nodes["Principled BSDF"].inputs["Emission Color"].default_value = (1, 1, 1, 1)
    BULB.node_tree.nodes["Principled BSDF"].inputs["Emission Strength"].default_value = 9
    for x, y in BUOYS:
        light("POINT", "b", 26, (1, 1, 1), (x, y, 1.86), shadow_soft_size=0.18)
    for o in col.objects:
        if o.name.startswith("ball") and o.active_material == BULB:
            o.visible_shadow = False
    os.makedirs(OUT + "glow", exist_ok=True)
    for f in [1] if len(sys.argv) < 5 else range(1, 217, 12):
        shot("glow/%04d.exr" % f, W, H, SPP, f, (0, 1, 0, 0.62))
        print("FRAME", f, flush=True)
if MODE == "sea":
    a, b, st = map(int, sys.argv[4:7])
    r.image_settings.color_depth = "16"
    cy.max_bounces = 4
    cy.transmission_bounces = 2
    cy.adaptive_threshold = 0.05
    cy.denoising_quality = "FAST"
    for o in named("buoy"):
        o.visible_camera = False
    for f in range(a, b, st):
        p = "sea/%04d.exr" % f
        if not os.path.exists(OUT + p):
            shot(p, W, H, SPP, f, (0, 1, 0, 0.62))
            print("FRAME", f, flush=True)
