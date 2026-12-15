#!/usr/bin/env python3
"""Figures for the final paper: SVG written here, rendered to PNG by headless Chromium (no plotting library needed).

  python3 paper/figures.py      # -> paper/figures/fig{1..4}.svg + .png (3x scale, ~620 dpi at one IEEE column)

Single-column figures, 700 px wide = 3.375 in. Numbers are copied from the results docs named beside each dataset.
Palette: dataviz reference categorical slots 1-2 (blue #257de0 local, orange #f47230 cloud), validated with
validate_palette.js (all checks pass; contrast < 3:1 for orange, so every mark is directly labelled)."""
import html, math, os, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "figures")
W = 700
FONT = "Liberation Sans, Arial, Helvetica, sans-serif"
INK, MUT, GRID, LINE = "#191919", "#666666", "#e6e6e6", "#9c9c9c"
BLUE, ORANGE = "#257de0", "#f47230"
BLUE_T, ORANGE_T = "#e3effd", "#fde8dc"      # tints for diagram boxes
RAMP = ["#cce3fd", "#b6d5f8", "#9dc8f7", "#84b9f3", "#6aabf1", "#519ced", "#338ced", "#257de0", "#2370cd",
        "#1b64be", "#1757ac", "#0f4a96", "#0e3d7e"]   # sequential blue 100 -> 700


def esc(s):
    return html.escape(str(s), quote=True)


def text(x, y, s, size=20, fill=INK, anchor="start", weight="normal", style=""):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-family="{FONT}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}" {style}>{esc(s)}</text>')


def svg(h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" viewBox="0 0 {W} {h}">'
            f'<rect width="{W}" height="{h}" fill="#ffffff"/>{body}</svg>')


# ---------- Fig. 1: pipeline ----------
def fig1():
    b = []
    defs = ('<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{MUT}"/></marker></defs>')
    b.append(defs)

    def box(x, y, w, h, l1, l2=None, fill="#f4f4f4", stroke=LINE):
        b.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        if l2:
            b.append(text(x + w / 2, y + h / 2 - 4, l1, 21, INK, "middle", "bold"))
            b.append(text(x + w / 2, y + h / 2 + 22, l2, 18, MUT, "middle"))
        else:
            b.append(text(x + w / 2, y + h / 2 + 7, l1, 21, INK, "middle", "bold"))

    def arrow(x1, y1, x2, y2):
        b.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{MUT}" stroke-width="2" marker-end="url(#ar)"/>')

    L, R, BW, BH, G = 14, 374, 312, 64, 30
    y = 10
    box(L, y, W - 2 * L, BH, "Packet capture", "5.46 TB, six competition days"); arrow(W / 2, y + BH, W / 2, y + BH + G)
    y += BH + G
    box(L, y, W - 2 * L, BH, "Zeek", "protocol logs + deep-packet scripts (JA4, TCP/IP, ARP, files)")
    y0 = y + BH
    rows = [(("Events", "one line per behavior, 60 s windows"), ("Host profiles", "each host over the whole day")),
            (("Signatures", "2.1 M events → ~70 k per day"), ("Rules + isolation forest", "scan, beacon, flood, …")),
            (("Local Qwen3.5-4B", "one-token yes/no + verified facts"), ("Behavior-first queue", "~10 % of hosts")),
            (("Ranked event queue", "what an analyst reads first"), ("Cloud review (optional)", "a few hundred calls"))]
    ys = []
    for k, (lt, rt) in enumerate(rows):
        yy = y0 + G + k * (BH + G); ys.append(yy)
        local = lt[0].startswith("Local"); cloud = rt[0].startswith("Cloud")
        box(L, yy, BW, BH, *lt, fill=BLUE_T if local else "#f4f4f4", stroke=BLUE if local else LINE)
        box(R, yy, BW, BH, *rt, fill=ORANGE_T if cloud else "#f4f4f4", stroke=ORANGE if cloud else LINE)
    arrow(L + BW / 2, y0, L + BW / 2, ys[0]); arrow(R + BW / 2, y0, R + BW / 2, ys[0])
    for k in range(3):
        arrow(L + BW / 2, ys[k] + BH, L + BW / 2, ys[k + 1]); arrow(R + BW / 2, ys[k] + BH, R + BW / 2, ys[k + 1])
    arrow(L + BW, ys[2] + BH / 2, R, ys[2] + BH / 2)                      # the 4B's top scores pre-filter hosts
    h = ys[-1] + BH + 10
    return svg(h, "".join(b)), h


# ---------- shared dot-plot axis ----------
def xaxis(b, x0, x1, top, bottom, lo, hi, ticks, fmt="{:.1f}", title=None):
    sx = lambda v: x0 + (v - lo) / (hi - lo) * (x1 - x0)
    for t in ticks:
        b.append(f'<line x1="{sx(t):.1f}" y1="{top}" x2="{sx(t):.1f}" y2="{bottom}" stroke="{GRID}" stroke-width="1.5"/>')
        b.append(text(sx(t), bottom + 26, fmt.format(t), 18, MUT, "middle"))
    if title:
        b.append(text((x0 + x1) / 2, bottom + 54, title, 18, MUT, "middle"))
    return sx


# ---------- Fig. 2: verified facts, all vs non-web (A5-RESULTS.md, DEEP-RESULTS.md) ----------
def fig2():
    rows = [("Plain (production)", 0.754, 0.483), ("+ verified facts", 0.799, 0.618),
            ("+ facts + host type", 0.787, 0.618), ("+ deep-packet facts", 0.817, 0.718),
            ("+ facts + context", 0.843, 0.801), ("Cloud, no facts", 0.868, 0.810)]
    b = []; x0, x1, top, rh = 250, 680, 56, 50
    bottom = top + rh * len(rows)
    sx = xaxis(b, x0, x1, top, bottom, 0.4, 0.95, [0.4, 0.5, 0.6, 0.7, 0.8, 0.9], title="AUC on inv5's 199 hand labels")
    b.append(f'<line x1="{sx(0.5):.1f}" y1="{top}" x2="{sx(0.5):.1f}" y2="{bottom}" stroke="{MUT}" stroke-width="1.5" stroke-dasharray="5 4"/>')
    b.append(text(sx(0.5) + 6, top - 8, "chance", 16, MUT))
    # legend (two series: legend + direct value labels)
    b.append(f'<circle cx="{x0 + 6}" cy="18" r="8" fill="{BLUE}"/>'); b.append(text(x0 + 20, 25, "All events", 18))
    b.append(f'<rect x="{x0 + 150}" y="10" width="16" height="16" rx="2" fill="{ORANGE}"/>')
    b.append(text(x0 + 174, 25, "Non-web events", 18))
    for k, (name, a, nw) in enumerate(rows):
        cy = top + rh * k + rh / 2
        cloud = name.startswith("Cloud")
        b.append(text(x0 - 14, cy + 6, name, 19, INK, "end", "bold" if cloud else "normal"))
        b.append(f'<line x1="{sx(nw):.1f}" y1="{cy}" x2="{sx(a):.1f}" y2="{cy}" stroke="{LINE}" stroke-width="2"/>')
        b.append(f'<rect x="{sx(nw) - 8:.1f}" y="{cy - 8}" width="16" height="16" rx="2" fill="{ORANGE}" stroke="#fff" stroke-width="2"/>')
        b.append(f'<circle cx="{sx(a):.1f}" cy="{cy}" r="9" fill="{BLUE}" stroke="#fff" stroke-width="2"/>')
        b.append(text(sx(a) + 14, cy + 6, f"{a:.3f}".lstrip("0"), 16, INK))
        b.append(text(sx(nw) - 14, cy + 6, f"{nw:.3f}".lstrip("0"), 16, INK, "end"))
    h = bottom + 64
    return svg(h, "".join(b)), h


# ---------- Fig. 3: model bake-off (A3b-RESULTS.md; Foundation-Sec from A3-RESULTS.md) ----------
def fig3():
    rows = [("Gemma-4-12B", 0.795, False), ("DeepSeek-V4-Pro-Qwen3.5-9B", 0.795, False), ("Gemma-4-E4B", 0.775, False),
            ("MiMo-V2.6-Distill-Qwen-9B", 0.766, False), ("Qwen3.5-4B (production)", 0.761, None),
            ("Qwen3.5-9B", 0.760, False), ("Qwen3.5-4B, 8-bit", 0.754, False), ("Gemma-4-26B-A4B REAP-14B", 0.733, False),
            ("Nemotron-3-Nano-4B", 0.673, True), ("Ministral-3-14B", 0.666, True), ("Qwen3-4B-Instruct-2507", 0.662, True),
            ("Foundation-Sec-8B (security)", 0.645, True), ("Ministral-3-8B", 0.633, True), ("Gemma-3-12B", 0.631, True)]
    b = []; x0, x1, top, rh = 300, 680, 50, 34
    bottom = top + rh * len(rows)
    sx = xaxis(b, x0, x1, top, bottom, 0.6, 0.9, [0.6, 0.7, 0.8, 0.9], title="AUC on inv5's 199 hand labels")
    b.append(f'<line x1="{sx(0.868):.1f}" y1="{top - 10}" x2="{sx(0.868):.1f}" y2="{bottom}" stroke="{ORANGE}" stroke-width="2" stroke-dasharray="6 4"/>')
    b.append(text(sx(0.868) - 6, top - 18, "cloud .868", 16, INK, "end"))
    for k, (name, a, worse) in enumerate(rows):
        cy = top + rh * k + rh / 2
        ref = worse is None
        b.append(text(x0 - 14, cy + 6, name + (" *" if worse else ""), 17, INK, "end", "bold" if ref else "normal"))
        b.append(f'<line x1="{x0}" y1="{cy}" x2="{sx(a):.1f}" y2="{cy}" stroke="{GRID}" stroke-width="2"/>')
        if ref:
            b.append(f'<circle cx="{sx(a):.1f}" cy="{cy}" r="9" fill="{BLUE}" stroke="#fff" stroke-width="2"/>')
        else:  # hollow = significantly worse (secondary encoding alongside the asterisk)
            b.append(f'<circle cx="{sx(a):.1f}" cy="{cy}" r="8" fill="{"#ffffff" if worse else LINE}" stroke="{MUT if worse else LINE}" stroke-width="2"/>')
        b.append(text(sx(a) + 14, cy + 6, f"{a:.3f}".lstrip("0"), 15, INK if ref else MUT, weight="bold" if ref else "normal"))
    h = bottom + 64
    return svg(h, "".join(b)), h


# ---------- Fig. 4: planted-attack recall (R4-RESULTS.md, six events pooled) ----------
def fig4():
    cols = ["Behavior\nlabel", "Any\nlabel", "60 s\nwindow", "Local\n4B", "Beacon\ndetector"]
    rows = [("Port scan, fresh", [67, 67, 35, 35, None]), ("Port scan, hidden", [18, 18, 28, 28, None]),
            ("Sweep, fresh", [18, 22, 50, 50, None]), ("Sweep, hidden", [4, 47, 28, 28, None]),
            ("Brute force, fresh", [None, 43, 0, 0, None]), ("Brute force, hidden", [None, 12, 0, 0, None]),
            ("Exfiltration, hidden", [8, 29, 0, 0, None]), ("Flood, fresh", [100, 100, 0, 0, None]),
            ("Flood, hidden", [32, 54, 0, 0, None]), ("Beacon, hidden", [14, 15, 0, 0, 85])]
    b = []; x0, top, cw, rh = 236, 62, 90, 40
    for j, c in enumerate(cols):
        for i, part in enumerate(c.split("\n")):
            b.append(text(x0 + cw * j + cw / 2, 22 + 22 * i, part, 17, INK, "middle", "bold"))
    for k, (name, vals) in enumerate(rows):
        y = top + rh * k
        b.append(text(x0 - 12, y + rh / 2 + 6, name, 18, INK, "end"))
        for j, v in enumerate(vals):
            x = x0 + cw * j
            if v is None:
                b.append(f'<rect x="{x + 1}" y="{y + 1}" width="{cw - 2}" height="{rh - 2}" rx="4" fill="#f4f4f4"/>')
                b.append(text(x + cw / 2, y + rh / 2 + 6, "–", 17, MUT, "middle")); continue
            fill = "#f7fafe" if v == 0 else RAMP[min(len(RAMP) - 1, int(v / 100 * (len(RAMP) - 1) + 0.5))]
            dark = v >= 55
            b.append(f'<rect x="{x + 1}" y="{y + 1}" width="{cw - 2}" height="{rh - 2}" rx="4" fill="{fill}"'
                     + ('' if v else f' stroke="{GRID}" stroke-width="1.5"') + '/>')
            b.append(text(x + cw / 2, y + rh / 2 + 6, f"{v} %", 17, "#ffffff" if dark else INK, "middle",
                          "bold" if v >= 80 else "normal"))
    h = top + rh * len(rows) + 12
    return svg(h, "".join(b)), h


def render(name, s, h):
    os.makedirs(OUT, exist_ok=True)
    p_svg = os.path.join(OUT, name + ".svg")
    open(p_svg, "w").write(s)
    browser = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    with tempfile.TemporaryDirectory() as td:
        page = os.path.join(td, "f.html")
        open(page, "w").write(f'<!doctype html><html><head><meta charset="utf-8"><style>html,body{{margin:0;background:#fff}}'
                              f'</style></head><body>{s}</body></html>')
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=3",
                        f"--window-size={W},{h}", "--virtual-time-budget=1500",
                        f"--screenshot={os.path.join(OUT, name + '.png')}", "file://" + page],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    print(f"{name}: {W}x{h} -> {OUT}/{name}.png")
    return h


if __name__ == "__main__":
    sizes = {}
    for name, f in (("fig1", fig1), ("fig2", fig2), ("fig3", fig3), ("fig4", fig4)):
        s, h = f(); sizes[name] = render(name, s, h)
    import json
    json.dump(sizes, open(os.path.join(OUT, "sizes.json"), "w"))
