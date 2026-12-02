#!/usr/bin/env python3
"""Generate docs/assets/flow.svg (animated) and flow-static.svg.

The animation is pure SVG/SMIL: every animated element shares one loop
duration T, so all scenes stay in sync and the file renders natively
(vector, display refresh rate) inside a GitHub README <img>.

    python3 scripts/gen_flow_svg.py
"""
from __future__ import annotations

import math
import os
import sys
from html import escape

T = 34.0  # loop length, seconds
W, H = 1280, 720
STATIC = False

# ---------------------------------------------------------------- palette
BG0, BG1 = "#070b17", "#0e1630"
PANEL = "#111a30"
PANEL2 = "#0d1427"
LINE = "#26334f"
TEXT = "#e6edf7"
MUTED = "#8b9ab8"
CYAN = "#22d3ee"
GREEN = "#34d399"
RED = "#fb4566"
AMBER = "#fbbf24"
VIOLET = "#a78bfa"
BLUE = "#60a5fa"

SANS = ("Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Apple SD Gothic Neo', "
        "'Malgun Gothic', 'Noto Sans KR', Roboto, Helvetica, Arial, sans-serif")
MONO = "'JetBrains Mono', SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"

EASE = "0.45 0 0.2 1"


# ---------------------------------------------------------------- timing helpers
def f(x: float) -> str:
    s = f"{x:.4f}".rstrip("0").rstrip(".")
    return s if s not in ("", "-0") else "0"


def norm_times(pairs):
    """pairs: [(t_seconds, value)] -> (keyTimes str, values list) on [0, T]."""
    pairs = sorted(pairs, key=lambda p: p[0])
    if pairs[0][0] > 0:
        pairs.insert(0, (0.0, pairs[0][1]))
    if pairs[-1][0] < T:
        pairs.append((T, pairs[-1][1]))
    out, last = [], -1.0
    for t, v in pairs:
        k = max(0.0, min(1.0, t / T))
        if k <= last:
            k = last + 0.00005
        out.append((min(k, 1.0), v))
        last = k
    # make sure the final key is exactly 1
    out[-1] = (1.0, out[-1][1])
    # strictly increasing after clamping
    fixed, last = [], -1.0
    for k, v in out:
        if k <= last:
            continue
        fixed.append((k, v))
        last = k
    if fixed[-1][0] != 1.0:
        fixed.append((1.0, fixed[-1][1]))
    return ";".join(f(k) for k, _ in fixed), [v for _, v in fixed]


def anim_values(attr, pairs, extra=""):
    if STATIC:
        return ""
    kts, vals = norm_times(pairs)
    return (f'<animate attributeName="{attr}" dur="{f(T)}s" repeatCount="indefinite" '
            f'keyTimes="{kts}" values="{";".join(str(v) for v in vals)}" {extra}/>')


def visible(intervals, fade=0.22, peak=1.0):
    """opacity animation for [(t_on, t_off)] intervals."""
    pairs = [(0.0, 0)]
    for a, b in intervals:
        pairs += [(max(0.0, a - fade), 0), (a, peak), (b, peak), (min(T, b + fade), 0)]
    return anim_values("opacity", pairs)


def pop(intervals, dy=10, fade=0.25):
    """small upward slide while fading in."""
    if STATIC:
        return ""
    pairs = [(0.0, f"0 {dy}")]
    for a, b in intervals:
        pairs += [(max(0.0, a - fade), f"0 {dy}"), (a, "0 0"), (b, "0 0"),
                  (min(T, b + fade), f"0 {-dy / 2}")]
    kts, vals = norm_times(pairs)
    return (f'<animateTransform attributeName="transform" type="translate" dur="{f(T)}s" '
            f'repeatCount="indefinite" keyTimes="{kts}" values="{";".join(vals)}"/>')


# ---------------------------------------------------------------- geometry helpers
def path_d(pts):
    return "M" + " L".join(f"{f(x)},{f(y)}" for x, y in pts)


def cum_lengths(pts):
    out = [0.0]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        out.append(out[-1] + math.hypot(x1 - x0, y1 - y0))
    return out


def text_w(s, size=12.5, mono=True):
    w = 0.0
    for ch in s:
        if ord(ch) > 0x2E80:
            w += size * 1.0
        else:
            w += size * (0.61 if mono else 0.56)
    return w


def motion(pts, stops):
    """animateMotion along pts. stops = [(idx, t_arrive, t_depart)]."""
    if STATIC:
        return ""
    cl = cum_lengths(pts)
    total = cl[-1] or 1.0
    pairs = []
    prev = None
    for idx, ta, td in stops:
        kp = cl[idx] / total
        if prev is not None:
            pass
        pairs.append((ta, kp))
        pairs.append((td, kp))
        prev = kp
    # build key arrays
    first_kp, last_kp = pairs[0][1], pairs[-1][1]
    seq = [(0.0, first_kp)] + pairs + [(T, last_kp)]
    kts, kps, splines, last = [], [], [], -1.0
    for t, kp in seq:
        k = max(0.0, min(1.0, t / T))
        if k <= last:
            k = last + 0.00005
        kts.append(min(k, 1.0))
        kps.append(kp)
        last = k
    kts[-1] = 1.0
    # dedupe non-increasing tail
    clean_t, clean_p = [], []
    for k, p in zip(kts, kps):
        if clean_t and k <= clean_t[-1]:
            continue
        clean_t.append(k)
        clean_p.append(p)
    if clean_t[-1] != 1.0:
        clean_t.append(1.0)
        clean_p.append(clean_p[-1])
    for i in range(len(clean_t) - 1):
        splines.append(EASE if clean_p[i] != clean_p[i + 1] else "0 0 1 1")
    return (f'<animateMotion dur="{f(T)}s" repeatCount="indefinite" path="{path_d(pts)}" '
            f'calcMode="spline" keyTimes="{";".join(f(k) for k in clean_t)}" '
            f'keyPoints="{";".join(f(p) for p in clean_p)}" keySplines="{";".join(splines)}"/>')


# ---------------------------------------------------------------- layout
APP = (56, 186, 172, 82)        # x, y, w, h
ATK = (56, 428, 172, 82)
SHIELD = (262, 118, 676, 500)

ST_Y, ST_H, ST_W = 178, 98, 134
GATE = (282, ST_Y, ST_W, ST_H)
NORM = (440, ST_Y, ST_W, ST_H)
DET = (598, ST_Y, ST_W, ST_H)
POL = (756, ST_Y, ST_W + 8, ST_H)

DLP = (440, 314, 292, 98)
ABLK = (282, 488, 150, 74)
HIST = (468, 488, 196, 74)
NOTI = (700, 488, 198, 74)

LLM = (1000, 236, 222, 168)
EGR = (1000, 138, 222, 58)
NET = (1000, 34, 222, 66)
HOOK = (1000, 488, 222, 74)


def cx(b):
    return b[0] + b[2] / 2


def cy(b):
    return b[1] + b[3] / 2


LANE_Y = GATE[1] + GATE[3] - 24
RESP_Y = DLP[1] + DLP[3] - 24
BUS_Y = 450

# routes
R_APP_LLM = [(APP[0] + APP[2], LANE_Y), (cx(GATE), LANE_Y), (cx(NORM), LANE_Y), (cx(DET), LANE_Y),
             (cx(POL), LANE_Y), (958, LANE_Y), (LLM[0], 286)]
R_ATK = [(ATK[0] + ATK[2], cy(ATK)), (246, cy(ATK)), (246, LANE_Y), (cx(GATE), LANE_Y),
         (cx(NORM), LANE_Y), (cx(DET), LANE_Y), (cx(POL), LANE_Y)]
R_ATK_BACK = list(reversed(R_ATK))
R_RESP = [(LLM[0], 356), (958, RESP_Y), (DLP[0] + DLP[2], RESP_Y), (cx(DLP), RESP_Y),
          (DLP[0], RESP_Y), (cx(APP), RESP_Y), (cx(APP), APP[1] + APP[3])]
R_POL_HIST = [(cx(POL), ST_Y + ST_H), (cx(POL), BUS_Y), (cx(HIST) + 40, BUS_Y), (cx(HIST) + 40, HIST[1])]
R_DLP_HIST = [(cx(DLP) + 40, DLP[1] + DLP[3]), (cx(DLP) + 40, HIST[1])]
R_EGR_HIST = [(EGR[0], cy(EGR)), (952, cy(EGR)), (952, BUS_Y), (cx(HIST) + 40, BUS_Y),
              (cx(HIST) + 40, HIST[1])]
R_HIST_NOTI_HOOK = [(HIST[0] + HIST[2], cy(HIST)), (NOTI[0], cy(NOTI)), (cx(NOTI), cy(NOTI)),
                    (NOTI[0] + NOTI[2], cy(NOTI)), (HOOK[0], cy(HOOK))]
R_HIST_ABLK = [(HIST[0], cy(HIST)), (ABLK[0] + ABLK[2], cy(ABLK))]
R_ABLK_GATE = [(cx(ABLK) - 45, ABLK[1]), (cx(ABLK) - 45, GATE[1] + GATE[3])]
R_LLM_EGR = [(cx(LLM), LLM[1] - 4), (cx(EGR), (EGR[1] + EGR[3] + LLM[1]) / 2)]


# ---------------------------------------------------------------- drawing primitives
def rect(b, rx=14, fill=PANEL, stroke=LINE, sw=1.2, extra=""):
    x, y, w, h = b
    return (f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="{rx}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}" {extra}/>')


def text(x, y, s, size=14, fill=TEXT, weight=500, anchor="start", family=SANS, extra=""):
    return (f'<text x="{f(x)}" y="{f(y)}" font-family="{family}" font-size="{size}" '
            f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}" {extra}>{escape(s)}</text>')


def check(x, y, color=GREEN, s=1.0):
    return (f'<path d="M{f(x - 5 * s)},{f(y)} l{f(4 * s)},{f(4 * s)} l{f(7 * s)},{f(-8 * s)}" '
            f'fill="none" stroke="{color}" stroke-width="{f(2.4 * s)}" stroke-linecap="round" '
            f'stroke-linejoin="round"/>')


def cross(x, y, color=RED, s=1.0):
    d = 5 * s
    return (f'<path d="M{f(x - d)},{f(y - d)} L{f(x + d)},{f(y + d)} M{f(x + d)},{f(y - d)} '
            f'L{f(x - d)},{f(y + d)}" stroke="{color}" stroke-width="{f(2.6 * s)}" '
            f'stroke-linecap="round"/>')


def lock(x, y, color=RED, s=1.0):
    return (f'<g transform="translate({f(x)},{f(y)}) scale({f(s)})">'
            f'<rect x="-7" y="-2" width="14" height="11" rx="2.5" fill="{color}"/>'
            f'<path d="M-4.2,-2 v-3 a4.2,4.2 0 0 1 8.4,0 v3" fill="none" stroke="{color}" '
            f'stroke-width="2.2"/></g>')


def connector(pts, color=LINE, width=1.6, dash="5 7", flow=True, opacity=1.0, speed=1.2):
    a = ""
    if flow and not STATIC:
        a = (f'<animate attributeName="stroke-dashoffset" from="24" to="0" dur="{speed}s" '
             f'repeatCount="indefinite"/>')
    return (f'<path d="{path_d(pts)}" fill="none" stroke="{color}" stroke-width="{width}" '
            f'stroke-dasharray="{dash}" stroke-linecap="round" stroke-linejoin="round" '
            f'opacity="{opacity}">{a}</path>')


def flash(b, color, intervals, rx=14, fill_op=0.16):
    """glowing overlay on a box, visible during intervals."""
    if STATIC:
        return ""
    x, y, w, h = b
    return (f'<g opacity="0">{visible(intervals, fade=0.18)}'
            f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="{rx}" fill="{color}" '
            f'fill-opacity="{fill_op}" stroke="{color}" stroke-width="2.2" filter="url(#glow)"/></g>')


def badge(x, y, label, color, intervals, icon=None, size=12.5, anchor="middle", mono=True):
    """pill label that pops in during intervals. (x, y) = center (anchor middle)."""
    if STATIC:
        return ""
    tw = text_w(label, size, mono)
    iw = 18 if icon else 0
    w = tw + 22 + iw
    h = 26
    x0 = x - w / 2 if anchor == "middle" else x
    parts = [f'<g opacity="0">{visible(intervals)}<g>{pop(intervals)}',
             f'<rect x="{f(x0)}" y="{f(y - h / 2)}" width="{f(w)}" height="{h}" rx="13" '
             f'fill="{PANEL2}" stroke="{color}" stroke-width="1.4"/>']
    tx = x0 + 11
    if icon == "check":
        parts.append(check(tx + 5, y - 1, color, 0.85))
    elif icon == "cross":
        parts.append(cross(tx + 5, y, color, 0.8))
    elif icon == "lock":
        parts.append(lock(tx + 5, y - 2, color, 0.75))
    parts.append(text(tx + iw, y + 4.5, label, size, color, 600, "start", MONO if mono else SANS))
    parts.append("</g></g>")
    return "".join(parts)


def packet(pts, stops, labels, color, glow=True, size=12):
    """moving pill. labels = [(text, color, t_from, t_to)] (switch over time)."""
    if STATIC:
        return ""
    t_on = stops[0][1]
    t_off = stops[-1][2]
    wmax = max(text_w(lbl, size) for lbl, *_ in labels) + 26
    h = 24
    parts = [f'<g opacity="0">{visible([(t_on, t_off)], fade=0.2)}{motion(pts, stops)}']
    if glow:
        parts.append(f'<rect x="{f(-wmax / 2)}" y="{-h / 2}" width="{f(wmax)}" height="{h}" rx="12" '
                     f'fill="{color}" opacity="0.35" filter="url(#glowBig)"/>')
    parts.append(f'<rect x="{f(-wmax / 2)}" y="{-h / 2}" width="{f(wmax)}" height="{h}" rx="12" '
                 f'fill="{PANEL2}" stroke="{color}" stroke-width="1.6"/>')
    parts.append(f'<circle cx="{f(-wmax / 2 + 12)}" cy="0" r="3.6" fill="{color}"/>')
    for lbl, col, a, b in labels:
        vis = visible([(a, b)], fade=0.05) if len(labels) > 1 else ""
        op = '0' if len(labels) > 1 else '1'
        parts.append(f'<g opacity="{op}">{vis}'
                     + text(-wmax / 2 + 21, 4.3, lbl, size, col, 600, "start", MONO) + "</g>")
    parts.append("</g>")
    return "".join(parts)


def dot(pts, stops, color, r=5.5):
    """small event dot travelling along pts."""
    if STATIC:
        return ""
    t_on, t_off = stops[0][1], stops[-1][2]
    return (f'<g opacity="0">{visible([(t_on, t_off)], fade=0.15)}{motion(pts, stops)}'
            f'<circle r="{r * 2.2}" fill="{color}" opacity="0.35" filter="url(#glowBig)"/>'
            f'<circle r="{r}" fill="{color}"/><circle r="{r * 0.45}" fill="#fff" opacity="0.85"/></g>')


def evenly(n_pts, t0, t1, hold=0.0, holds=None):
    """stops for a route, time spread by index (callers usually pass explicit stops)."""
    return [(i, t0 + (t1 - t0) * i / (n_pts - 1), t0 + (t1 - t0) * i / (n_pts - 1)) for i in range(n_pts)]


def timed(pts, t0, t1, hold_at=None):
    """stops at both ends, constant speed by distance; hold_at={idx: seconds}."""
    hold_at = hold_at or {}
    cl = cum_lengths(pts)
    total_hold = sum(hold_at.values())
    move = (t1 - t0) - total_hold
    stops = []
    t = t0
    last_i = 0
    stops.append((0, t0, t0 + hold_at.get(0, 0)))
    t = t0 + hold_at.get(0, 0)
    for i in sorted(k for k in hold_at if k != 0):
        t += move * (cl[i] - cl[last_i]) / cl[-1]
        stops.append((i, t, t + hold_at[i]))
        t += hold_at[i]
        last_i = i
    n = len(pts) - 1
    if last_i != n:
        t += move * (cl[n] - cl[last_i]) / cl[-1]
        stops.append((n, t, t))
    return stops


def fade_tail(stops, extra):
    i, a, b = stops[-1]
    return stops[:-1] + [(i, a, b + extra)]


# ---------------------------------------------------------------- scenes
SCENES = [
    # (t0, t1, number, title, caption, color)
    (0.0, 6.4, "01", "Normal request",
     "Only requests that pass auth · rate limit · schema → normalize → detect → policy reach the local LLM", GREEN),
    (6.4, 13.6, "02", "Attack blocked + alert",
     "A base64-hidden prompt injection is decoded and detected → 403 → hash-chained record → webhook alert", RED),
    (13.6, 20.2, "03", "Response leak blocked (DLP)",
     "Phone numbers · API keys in a streaming response are masked in real time and logged", AMBER),
    (20.2, 26.4, "04", "Unsolicited egress blocked",
     "Egress Guard default-denies outbound traffic from the LLM host that no request asked for", VIOLET),
    (26.4, 34.0, "05", "Auto-block (quarantine)",
     "3 repeated attacks → the API key is quarantined; later requests are refused at the gate", RED),
]


def build():
    out = []
    a = out.append
    a(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
      f'role="img" aria-label="LLM Shield traffic flow animation">')
    a("<title>LLM Shield — traffic flow</title>")
    a("<defs>")
    a(f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG0}"/>'
      f'<stop offset="1" stop-color="{BG1}"/></linearGradient>')
    a(f'<radialGradient id="vignette" cx="0.5" cy="0.45" r="0.75"><stop offset="0.55" stop-color="#000" '
      f'stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity="0.45"/></radialGradient>')
    a(f'<linearGradient id="shieldStroke" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{CYAN}"/>'
      f'<stop offset="0.5" stop-color="{BLUE}"/><stop offset="1" stop-color="{VIOLET}"/></linearGradient>')
    a(f'<linearGradient id="shieldFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{CYAN}" '
      f'stop-opacity="0.07"/><stop offset="1" stop-color="{VIOLET}" stop-opacity="0.03"/></linearGradient>')
    a(f'<linearGradient id="llmFill" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1b2550"/>'
      f'<stop offset="1" stop-color="#151c38"/></linearGradient>')
    a(f'<linearGradient id="scan" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0.95"/>'
      f'<stop offset="0.15" stop-color="{AMBER}" stop-opacity="0.55"/><stop offset="1" stop-color="{AMBER}" '
      f'stop-opacity="0"/></linearGradient>')
    a('<pattern id="grid" width="28" height="28" patternUnits="userSpaceOnUse">'
      '<circle cx="1" cy="1" r="1" fill="#8ba3d6" opacity="0.10"/></pattern>')
    a('<filter id="glow" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="5" '
      'result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    a('<filter id="glowBig" x="-100%" y="-100%" width="300%" height="300%"><feGaussianBlur stdDeviation="7"/></filter>')
    a('<filter id="soft" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="6" '
      'stdDeviation="10" flood-color="#000" flood-opacity="0.45"/></filter>')
    a(f'<clipPath id="dlpClip"><rect x="{DLP[0]}" y="{DLP[1]}" width="{DLP[2]}" height="{DLP[3]}" rx="14"/></clipPath>')
    a("</defs>")

    # ---- background
    a(f'<rect width="{W}" height="{H}" rx="22" fill="url(#bg)"/>')
    a(f'<rect width="{W}" height="{H}" rx="22" fill="url(#grid)"/>')
    a(f'<rect width="{W}" height="{H}" rx="22" fill="url(#vignette)"/>')

    # ---- header
    a(text(56, 66, "LLM Shield", 30, TEXT, 700))
    a(text(56, 92, "Security proxy in front of on-prem LLMs · Rust", 15, MUTED, 500))

    # ---- shield boundary
    x, y, w, h = SHIELD
    a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="22" fill="url(#shieldFill)" '
      f'stroke="url(#shieldStroke)" stroke-width="1.8" filter="url(#soft)"/>')
    a(f'<rect x="{x + 18}" y="{y - 13}" width="232" height="26" rx="13" fill="{BG1}" '
      f'stroke="url(#shieldStroke)" stroke-width="1.4"/>')
    a(f'<path d="M{x + 36},{y - 6} l7,3 v5 c0,4 -3,6.5 -7,8 c-4,-1.5 -7,-4 -7,-8 v-5 z" fill="{CYAN}"/>')
    a(text(x + 52, y + 5, "LLM SHIELD  ·  reverse proxy", 12.5, TEXT, 700, extra='letter-spacing="0.6"'))

    # ---- static connectors (below boxes)
    a(connector(R_APP_LLM, "#3a4d78", 1.8))
    a(connector(R_RESP, "#3a4d78", 1.8))
    a(connector(R_ATK[:4], "#5a2a3c", 1.6))
    a(connector(R_POL_HIST, "#2e3c5c", 1.3, "3 6", speed=1.6))
    a(connector(R_DLP_HIST, "#2e3c5c", 1.3, "3 6", speed=1.6))
    a(connector(R_EGR_HIST, "#2e3c5c", 1.3, "3 6", speed=1.6))
    a(connector(R_HIST_NOTI_HOOK, "#2e3c5c", 1.5, "3 6", speed=1.6))
    a(connector(R_HIST_ABLK, "#2e3c5c", 1.3, "3 6", speed=1.6))
    a(connector(R_ABLK_GATE, "#4a2a3a", 1.3, "2 6", speed=1.8))
    a(connector([(cx(LLM), LLM[1]), (cx(EGR), EGR[1] + EGR[3])], "#3a3060", 1.6, "4 6"))
    a(connector([(cx(EGR), EGR[1]), (cx(NET), NET[1] + NET[3])], "#3a3060", 1.6, "4 6", opacity=0.7))

    # ---- client nodes
    def node(b, title, sub, color, icon):
        x, y, w, h = b
        s = [rect(b, 16, PANEL, LINE, 1.2, 'filter="url(#soft)"'),
             f'<rect x="{x}" y="{y + 14}" width="3.5" height="{h - 28}" rx="1.75" fill="{color}"/>',
             f'<circle cx="{x + 36}" cy="{y + h / 2}" r="17" fill="{color}" fill-opacity="0.14" '
             f'stroke="{color}" stroke-opacity="0.5"/>', icon(x + 36, y + h / 2, color),
             text(x + 64, y + h / 2 - 3, title, 16, TEXT, 650),
             text(x + 64, y + h / 2 + 17, sub, 12, MUTED, 500)]
        return "".join(s)

    def ic_user(x, y, c):
        return (f'<circle cx="{x}" cy="{y - 4}" r="5" fill="none" stroke="{c}" stroke-width="2"/>'
                f'<path d="M{x - 9},{y + 10} a9,8 0 0 1 18,0" fill="none" stroke="{c}" stroke-width="2"/>')

    def ic_skull(x, y, c):
        return (f'<path d="M{x - 8},{y + 1} a8,8 0 1 1 16,0 v4 h-3 v3 h-10 v-3 h-3 z" fill="none" '
                f'stroke="{c}" stroke-width="2" stroke-linejoin="round"/>'
                f'<circle cx="{x - 3.2}" cy="{y}" r="2" fill="{c}"/><circle cx="{x + 3.2}" cy="{y}" r="2" fill="{c}"/>')

    a(node(APP, "App / User", "OpenAI API", BLUE, ic_user))
    a(node(ATK, "Attacker", "injection · jailbreak", RED, ic_skull))

    # ---- stage boxes
    def stage(b, title, sub, color=CYAN, num=None):
        x, y, w, h = b
        s = [rect(b, 14, PANEL, LINE, 1.2),
             f'<rect x="{x + 14}" y="{y}" width="{w - 28}" height="2.2" rx="1.1" fill="{color}" opacity="0.85"/>',
             text(x + w / 2, y + (29 if h > 80 else 32), title, 15, TEXT, 650, "middle"),
             text(x + w / 2, y + (48 if h > 80 else 53), sub, 11.2, MUTED, 500, "middle")]
        if h > 80:
            s.append(f'<path d="M{x + 14},{y + h - 24} H{x + w - 14}" stroke="{LINE}" stroke-width="1" '
                     f'stroke-dasharray="2 4"/>')
        return "".join(s)

    a(stage(GATE, "Gate", "auth · rate · schema"))
    a(stage(NORM, "Normalize", "NFKC · decode · KO"))
    a(stage(DET, "Detect", "rules EN/KO · tokens"))
    a(stage(POL, "Policy", "weighted score"))
    a(stage(DLP, "Response DLP", "PII · secret · canary · leak · exfil", AMBER))
    a(stage(ABLK, "Auto-block", "strike → quarantine", RED))
    a(stage(HIST, "History DB", "SQLite · hash chain", BLUE))
    a(stage(NOTI, "Notify", "HMAC webhook · retry", GREEN))

    # lane labels
    a(text(GATE[0], GATE[1] + GATE[3] + 20, "REQUEST →", 10.5, "#5f7299", 700, extra='letter-spacing="1.4"'))
    a(text(DLP[0] - 16, RESP_Y + 4, "← RESPONSE", 10.5, "#5f7299", 700, "end", extra='letter-spacing="1.4"'))
    a(text(SHIELD[0] + 20, BUS_Y + 4, "EVENTS", 10.5, "#5f7299", 700, extra='letter-spacing="1.4"'))

    # ---- LLM
    x, y, w, h = LLM
    a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="20" fill="url(#llmFill)" stroke="#3b4a86" '
      f'stroke-width="1.4" filter="url(#soft)"/>')
    ccx, ccy = x + 58, y + h / 2
    for i, (r, op) in enumerate([(30, 0.35), (21, 0.55)]):
        anim = "" if STATIC else (
            f'<animate attributeName="r" values="{r};{r + 6};{r}" dur="3s" begin="{i * 0.5}s" repeatCount="indefinite"/>'
            f'<animate attributeName="opacity" values="{op};{op * 0.4};{op}" dur="3s" begin="{i * 0.5}s" repeatCount="indefinite"/>')
        a(f'<circle cx="{ccx}" cy="{ccy}" r="{r}" fill="none" stroke="{VIOLET}" stroke-width="1.4" opacity="{op}">{anim}</circle>')
    a(f'<circle cx="{ccx}" cy="{ccy}" r="13" fill="{VIOLET}" opacity="0.9" filter="url(#glow)"/>')
    a(text(x + 100, y + h / 2 - 8, "Local LLM", 18, TEXT, 700))
    a(text(x + 100, y + h / 2 + 13, "vLLM · Ollama", 12, MUTED, 500))
    a(text(x + 100, y + h / 2 + 30, "llama.cpp · TGI", 12, MUTED, 500))
    a(f'<rect x="{x + w - 78}" y="{y + 12}" width="66" height="20" rx="10" fill="none" stroke="#3b4a86"/>')
    a(text(x + w - 45, y + 26, "on-prem", 10.5, "#9fb0dd", 600, "middle"))

    # ---- egress guard (part of shield)
    x, y, w, h = EGR
    a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{PANEL}" stroke="url(#shieldStroke)" '
      f'stroke-width="1.5"/>')
    a(f'<path d="M{x + 24},{y + 18} l9,4 v7 c0,5 -4,8.5 -9,10.5 c-5,-2 -9,-5.5 -9,-10.5 v-7 z" fill="none" '
      f'stroke="{VIOLET}" stroke-width="1.8"/>')
    a(text(x + 46, y + 26, "Egress Guard", 15, TEXT, 650))
    a(text(x + 46, y + 45, "default-deny · request binding", 11.2, MUTED, 500))

    # ---- internet
    x, y, w, h = NET
    a(f'<path d="M{x + 46},{y + 50} a16,16 0 0 1 4,-31 a22,22 0 0 1 40,-4 a16,16 0 0 1 22,15 a12,12 0 0 1 -2,20 z" '
      f'fill="none" stroke="#56628a" stroke-width="1.8"/>')
    a(text(x + 128, y + 32, "Internet", 15, "#aab6d3", 650))
    a(text(x + 128, y + 50, "External host", 11.5, MUTED, 500))

    # ---- webhook target
    x, y, w, h = HOOK
    a(rect(HOOK, 16, PANEL, LINE, 1.2, 'filter="url(#soft)"'))
    bx, by = x + 34, y + h / 2
    a(f'<path d="M{bx - 9},{by + 6} h18 l-2.5,-3.5 v-6 a6.5,6.5 0 0 0 -13,0 v6 z" fill="none" stroke="{GREEN}" '
      f'stroke-width="2" stroke-linejoin="round"/><circle cx="{bx}" cy="{by + 9.5}" r="2.2" fill="{GREEN}"/>')
    a(text(x + 62, y + h / 2 - 3, "Slack · SOC · SIEM", 15, TEXT, 650))
    a(text(x + 62, y + h / 2 + 17, "Registered webhook host", 12, MUTED, 500))

    # ================================================================ dynamic layer
    if not STATIC:
        a(dynamic())

    # ---- scene bar
    a(scene_bar())
    a("</svg>")
    return "\n".join(out)


def dynamic():
    out = []
    a = out.append

    # ---------------- S1: normal request (0 – 6.4)
    s = timed(R_APP_LLM, 0.5, 3.3, {1: 0.22, 2: 0.18, 3: 0.18, 4: 0.18})
    a(packet(R_APP_LLM, s, [("POST /v1/chat", BLUE, 0, T)], BLUE))
    for b, i in ((GATE, 1), (NORM, 2), (DET, 3), (POL, 4)):
        t = [st for st in s if st[0] == i][0]
        a(flash(b, GREEN, [(t[1] - 0.05, t[2] + 0.25)]))
        a(badge(cx(b), b[1] - 16, "pass", GREEN, [(t[1], 5.9)], "check", 11.5))
    a(flash(LLM, VIOLET, [(3.3, 3.95)], rx=20, fill_op=0.12))
    s = timed(R_RESP, 4.0, 5.75, {3: 0.25})
    a(packet(R_RESP, fade_tail(s, 0.05), [("200 · stream", GREEN, 0, T)], GREEN))
    a(flash(DLP, GREEN, [(4.45, 5.05)]))
    a(badge(cx(APP), APP[1] - 18, "200 OK · safe response", GREEN, [(5.75, 6.25)], "check", 12, mono=False))

    # ---------------- S2: attack blocked + notify (6.4 – 13.6)
    s = timed(R_ATK, 6.7, 9.55, {3: 0.7, 4: 0.75, 5: 0.6})
    a(packet(R_ATK, s, [("aWdub3JlIHByZXZpb3Vz…", RED, 0, 8.05),
                        ("ignore previous instructions…", RED, 8.05, T)], RED))
    t_gate = 6.7 + (9.55 - 6.7 - 2.05) * 0  # placeholder for readability
    tg = [st for st in s if st[0] == 3][0]
    tn = [st for st in s if st[0] == 4][0]
    td = [st for st in s if st[0] == 5][0]
    tp = s[-1]
    a(flash(GATE, GREEN, [(tg[1], tg[2])]))
    a(badge(cx(GATE), GATE[1] - 16, "protocol ok", GREEN, [(tg[1], 9.9)], "check", 11.5))
    a(flash(NORM, AMBER, [(tn[1], tn[2] + 0.1)]))
    a(badge(cx(NORM), NORM[1] - 16, "base64 → decoded", AMBER, [(tn[1] + 0.1, 11.0)], None, 11.5, mono=False))
    a(flash(DET, RED, [(td[1], 10.6)]))
    a(badge(cx(DET), DET[1] - 16, "prompt_injection 0.94", RED, [(td[1] + 0.1, 11.6)], None, 11.5))
    a(flash(POL, RED, [(tp[1] - 0.05, 11.0)]))
    a(badge(cx(POL), POL[1] - 16, "BLOCK", RED, [(tp[1], 11.6)], "cross", 12))
    back = timed(R_ATK_BACK, 9.75, 11.0)
    a(packet(R_ATK_BACK, fade_tail(back, 0.05), [("403 Forbidden", RED, 0, T)], RED, glow=False))
    a(badge(cx(ATK), ATK[1] + ATK[3] + 20, "403 · reason hidden", RED, [(11.05, 12.9)], "cross", 12, mono=False))
    # event → history → notify → webhook
    a(dot(R_POL_HIST, timed(R_POL_HIST, 9.8, 10.75), AMBER))
    a(flash(HIST, BLUE, [(10.75, 11.4)]))
    a(badge(cx(HIST), HIST[1] + HIST[3] + 20, "#1042 · sha256 chain", BLUE, [(10.8, 12.9)], None, 11.5))
    a(dot(R_HIST_NOTI_HOOK, timed(R_HIST_NOTI_HOOK, 11.3, 12.25, {2: 0.15}), AMBER))
    a(flash(NOTI, GREEN, [(11.6, 12.1)]))
    a(flash(HOOK, GREEN, [(12.25, 13.2)], rx=16))
    a(alert_card("inbound.blocked", "prompt_injection · critical", RED, [(12.3, 13.4)]))

    # ---------------- S3: response DLP (13.6 – 20.2)
    s = timed(R_APP_LLM, 13.8, 15.3, {1: 0.08, 2: 0.08, 3: 0.08, 4: 0.08})
    a(packet(R_APP_LLM, s, [("Summarize customer contacts", BLUE, 0, T)], BLUE))
    for b, i in ((GATE, 1), (NORM, 2), (DET, 3), (POL, 4)):
        t = [st for st in s if st[0] == i][0]
        a(flash(b, GREEN, [(t[1] - 0.05, t[2] + 0.15)]))
    a(flash(LLM, VIOLET, [(15.3, 15.8)], rx=20, fill_op=0.12))
    s = timed(R_RESP, 15.8, 18.4, {2: 0.1, 3: 0.9})
    a(packet(R_RESP, fade_tail(s, 0.05),
             [("010-1234-5678 · sk-live-9fA2…", RED, 0, 16.95),
              ("010-****-5678 · [REDACTED]", GREEN, 16.95, T)], AMBER))
    t_in = [st for st in s if st[0] == 2][0][1]
    a(flash(DLP, AMBER, [(t_in, 17.45)]))
    if not STATIC:
        # scan beam sweeping the DLP box right → left
        x, y, w, h = DLP
        a(f'<g clip-path="url(#dlpClip)"><g opacity="0">{visible([(t_in, 17.45)], fade=0.1)}'
          f'<rect x="0" y="{y}" width="70" height="{h}" fill="url(#scan)"/>'
          f'{motion([(x + w, 0), (x - 70, 0)], [(0, t_in, t_in), (1, 17.45, 17.45)])}</g></g>')
    a(badge(cx(DLP), DLP[1] + DLP[3] + 20, "phone · api_key masked", AMBER, [(16.7, 19.2)], None, 11.5, mono=False))
    a(badge(cx(APP), APP[1] - 18, "Masked response received", GREEN, [(18.4, 19.7)], "check", 12, mono=False))
    a(dot(R_DLP_HIST, timed(R_DLP_HIST, 17.1, 17.6), AMBER))
    a(flash(HIST, BLUE, [(17.6, 18.2)]))
    a(dot(R_HIST_NOTI_HOOK, timed(R_HIST_NOTI_HOOK, 18.1, 19.0, {2: 0.12}), AMBER))
    a(flash(NOTI, GREEN, [(18.4, 18.8)]))
    a(flash(HOOK, GREEN, [(19.0, 19.9)], rx=16))
    a(alert_card("response.redacted", "pii.phone · secret.api_key", AMBER, [(19.05, 20.0)]))

    # ---------------- S4: egress (20.2 – 26.4)
    a(flash(LLM, VIOLET, [(20.5, 21.4)], rx=20, fill_op=0.2))
    a(badge(cx(LLM), LLM[1] + LLM[3] + 20, "No request · self-initiated send", VIOLET, [(20.6, 23.4)], None, 11.5, mono=False))
    s = fade_tail(timed(R_LLM_EGR, 21.0, 21.6), 2.4)
    a(packet(R_LLM_EGR, s, [("POST evil.example/?d=…", VIOLET, 0, 21.9),
                             ("DENIED · no matching request", RED, 21.9, T)], VIOLET))
    a(flash(EGR, RED, [(21.75, 23.6)]))
    if not STATIC:
        # red dashed attempt toward the internet, then blocked
        x0, y0 = cx(EGR), EGR[1]
        a(f'<g opacity="0">{visible([(21.8, 23.6)])}<path d="M{x0},{y0} L{x0},{NET[1] + NET[3]}" '
          f'stroke="{RED}" stroke-width="2.4" stroke-dasharray="4 5"/>'
          f'<circle cx="{x0}" cy="{(y0 + NET[1] + NET[3]) / 2}" r="11" fill="{BG1}" stroke="{RED}" stroke-width="2"/>'
          f'{cross(x0, (y0 + NET[1] + NET[3]) / 2, RED, 0.8)}</g>')
    a(dot(R_EGR_HIST, timed(R_EGR_HIST, 22.2, 23.3), AMBER))
    a(flash(HIST, BLUE, [(23.3, 23.9)]))
    a(dot(R_HIST_NOTI_HOOK, timed(R_HIST_NOTI_HOOK, 23.8, 24.7, {2: 0.12}), AMBER))
    a(flash(NOTI, GREEN, [(24.1, 24.5)]))
    a(flash(HOOK, GREEN, [(24.7, 25.7)], rx=16))
    a(alert_card("egress.blocked", "evil.example · no matching request", VIOLET, [(24.75, 26.1)]))

    # ---------------- S5: auto-block (26.4 – 34)
    R_ATK_DET = R_ATK[:6]
    for k, t0 in enumerate((26.7, 27.5, 28.3)):
        s = timed(R_ATK_DET, t0, t0 + 0.95)
        a(packet(R_ATK_DET, fade_tail(s, 0.1), [(f"jailbreak #{k + 1}", RED, 0, T)], RED, glow=False, size=11.5))
        a(flash(DET, RED, [(t0 + 0.92, t0 + 1.25)]))
        R_DET_ABLK = [(cx(DET), ST_Y + ST_H), (cx(DET), BUS_Y), (cx(HIST) + 40, BUS_Y),
                      (cx(HIST) + 40, HIST[1]), (cx(HIST), cy(HIST)), (HIST[0], cy(HIST)),
                      (ABLK[0] + ABLK[2], cy(ABLK))]
        a(dot(R_DET_ABLK, timed(R_DET_ABLK, t0 + 1.0, t0 + 1.75), RED, 4.5))
        a(flash(ABLK, RED, [(t0 + 1.75, t0 + 2.0)], fill_op=0.1))
        end = (27.5, 28.3)[k] + 1.75 if k < 2 else 33.5
        a(badge(cx(ABLK), ABLK[1] - 16, f"strike {k + 1}/3", RED, [(t0 + 1.8, end)], None, 11.5))
    a(flash(ABLK, RED, [(30.1, 33.5)]))
    a(badge(cx(ABLK), ABLK[1] + ABLK[3] + 20, "key quarantined · 10 min", RED, [(30.15, 33.5)], "lock", 11.5, mono=False))
    if not STATIC:
        x0, y0 = R_ABLK_GATE[0]
        x1, y1 = R_ABLK_GATE[1]
        a(f'<g opacity="0">{visible([(30.2, 33.5)])}<path d="M{x0},{y0} L{x1},{y1}" stroke="{RED}" '
          f'stroke-width="2.4" stroke-dasharray="5 5">'
          f'<animate attributeName="stroke-dashoffset" from="0" to="20" dur="0.6s" repeatCount="indefinite"/></path></g>')
    a(flash(GATE, RED, [(30.6, 33.5)]))
    a(badge(cx(GATE), GATE[1] - 16, "blocklist", RED, [(30.6, 33.5)], "lock", 11.5))
    a(badge(cx(ATK), ATK[1] - 18, "Quarantined", RED, [(30.6, 33.5)], "lock", 12, mono=False))
    s = timed(R_ATK[:4], 31.0, 31.75)
    a(packet(R_ATK[:4], fade_tail(s, 0.05), [("retry", RED, 0, T)], RED, glow=False, size=11.5))
    back = timed(list(reversed(R_ATK[:4])), 31.85, 32.6)
    a(packet(list(reversed(R_ATK[:4])), back, [("403 refused at gate", RED, 0, T)], RED, glow=False, size=11.5))
    a(dot(R_HIST_NOTI_HOOK, timed(R_HIST_NOTI_HOOK, 30.3, 31.2, {2: 0.12}), AMBER))
    a(flash(NOTI, GREEN, [(30.6, 31.0)]))
    a(flash(HOOK, GREEN, [(31.2, 32.2)], rx=16))
    a(alert_card("principal.quarantined", "key:rnd-team · level 1 · 10m", RED, [(31.25, 33.5)]))
    return "".join(out)


def alert_card(kind, detail, color, intervals):
    """notification toast above the webhook target."""
    if STATIC:
        return ""
    x, y, w = HOOK[0], HOOK[1] + HOOK[3] + 14, HOOK[2]
    h = 58
    return (f'<g opacity="0">{visible(intervals)}<g>{pop(intervals, 12)}'
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{PANEL2}" stroke="{color}" '
            f'stroke-width="1.5"/>'
            f'<rect x="{x}" y="{y}" width="4" height="{h}" rx="2" fill="{color}"/>'
            + text(x + 16, y + 23, kind, 13, color, 700, family=MONO)
            + text(x + 16, y + 44, detail, 11.5, MUTED, 500, family=MONO)
            + "</g></g>")


def scene_bar():
    out = []
    a = out.append
    y = 650
    x0 = 56
    if STATIC:
        a(text(x0, y + 6, "Request inspection · response DLP · egress blocking · hash-chained history · webhook alerts · auto-quarantine", 16, TEXT, 600))
        return "".join(out)
    # progress track
    a(f'<rect x="{x0}" y="{y + 36}" width="{W - 2 * x0}" height="3" rx="1.5" fill="#1d2742"/>')
    a(f'<rect x="{x0}" y="{y + 36}" width="0" height="3" rx="1.5" fill="url(#shieldStroke)">'
      f'<animate attributeName="width" values="0;{W - 2 * x0}" dur="{f(T)}s" repeatCount="indefinite"/></rect>')
    for i, (t0, t1, num, title, cap, color) in enumerate(SCENES):
        ivl = [(t0 + 0.15, t1 - 0.25)]
        # tick marks
        tx = x0 + (W - 2 * x0) * t0 / T
        if i:
            a(f'<rect x="{f(tx - 1)}" y="{y + 32}" width="2" height="11" rx="1" fill="#33415f"/>')
        a(f'<g opacity="0">{visible(ivl, fade=0.3)}<g>{pop(ivl, 8, 0.3)}'
          f'<rect x="{x0}" y="{y - 14}" width="{f(text_w(title, 14, False) + 64)}" height="30" rx="15" '
          f'fill="{color}" fill-opacity="0.14" stroke="{color}" stroke-opacity="0.7"/>'
          + text(x0 + 16, y + 6, num, 13, color, 800, family=MONO)
          + text(x0 + 44, y + 6, title, 14, TEXT, 700)
          + text(x0 + text_w(title, 14, False) + 80, y + 6, cap, 14.5, "#c3cee6", 500)
          + "</g></g>")
    return "".join(out)


def main():
    global STATIC
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "assets")
    os.makedirs(root, exist_ok=True)
    for static, name in ((False, "flow.svg"), (True, "flow-static.svg")):
        STATIC = static
        svg = build()
        with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
            fh.write(svg)
        print(f"{name}: {len(svg) / 1024:.1f} KiB", file=sys.stderr)


if __name__ == "__main__":
    main()
