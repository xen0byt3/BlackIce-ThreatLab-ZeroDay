#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BLACKICE THREAT LAB - ZERO DAY EXPLOIT                      developed by xen0byt3
===========================================================================
blackice_threatlab_0day.py - self-contained cybersecurity training console.

  * Builds a 100-event synthetic zero-day attack dataset for Splunk Enterprise
    (attack_dataset/zero_day_attack_dataset_splunk.csv)
  * Forges a 735-frame synthetic capture for Wireshark / tcpdump
    (raw_packet/zero_day_raw_packet.pcapng) and replays it on the console
  * Prints embedded SPL hunting queries and Wireshark display filters, each
    with a live "expected hits" figure computed from the embedded data.

ALL DATA IS SYNTHETIC - for authorized security-training use only.

Run:     python3 blackice_threatlab_0day.py
Console: help | sudo ./threat-sim --run [--fast] | --rawpacket | --queries | --filters | --clean

Environment overrides (optional):
  BLACKICE_ROOT=/some/dir   workspace root (default: C:\\BlackIce-ZeroDay on Windows;
                            /media/sf_C_DRIVE/BlackIce-ZeroDay if that shared folder is
                            mounted on Linux; otherwise ./BlackIce-ZeroDay)
  BLACKICE_FAST=1           skip animation delays (same effect as: sudo ./threat-sim --run --fast)
  NO_COLOR=1                disable ANSI colors

Integrity: the embedded datasets are byte-exact. Every file is verified against a
SHA-256 digest before and after it is written.
"""
from __future__ import annotations

import base64
import csv
import datetime as dt
import fnmatch
import hashlib
import io
import json
import math
import os
import platform
import random
import re
import shlex
import shutil
import struct
import sys
import time
import zlib
from collections import Counter, OrderedDict

try:                                    # line editing / history on Linux & macOS
    import readline  # noqa: F401
except Exception:                       # pragma: no cover - Windows has no readline
    readline = None

# --------------------------------------------------------------------------- #
#  Constants
# --------------------------------------------------------------------------- #
APP_NAME = "BLACKICE THREAT LAB"
APP_VERSION = "1.3"
AUTHOR = "xen0byt3"
PROMPT_USER = "soc"
PROMPT_HOST = "blackice-threatlab"

ROOT_DIRNAME = "BlackIce-ZeroDay"
DIR_DATASET = "attack_dataset"
DIR_PACKET = "raw_packet"
CSV_NAME = "zero_day_attack_dataset_splunk.csv"
PCAP_NAME = "zero_day_raw_packet.pcapng"

EXPECTED_EVENTS = 100          # data rows in the CSV (header excluded)
EXPECTED_FRAMES = 735          # Enhanced Packet Blocks in the pcapng
CSV_SHA256 = "b828b64b875c14f83dccc6be1e94d51bc5936c77a98b7c9d2d7eb08a1b323559"
PCAP_SHA256 = "d25690778b03aab7557112dda3f1d6d001ba0dbda3f26d3220d4548e96b823fd"

# Fallback titles - used only when the terminal is too narrow for the full-size art below.
TITLE_MAIN = "BLACK ICE"
TITLE_SECONDARY = "THREAT LAB"
TITLE_SUB = "ZERO DAY EXPLOIT"

LIFECYCLE_SECONDS = 15.0       # --run progress bar duration
REPLAY_SECONDS = 420.0         # --run packet replay duration (7 minutes)

FAST = bool(os.environ.get("BLACKICE_FAST"))

# --------------------------------------------------------------------------- #
#  Terminal / ANSI layer  (Icescape palette: grays, slate, cool/sky blue, cyan)
# --------------------------------------------------------------------------- #
def _detect_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


USE_COLOR = _detect_color()

if os.name == "nt":                     # enable VT100 escape processing on Windows 10+
    try:
        os.system("")
    except Exception:
        pass

for _stream in (sys.stdout, sys.stderr):  # make box-drawing / arrows safe everywhere
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _fg(n: int) -> str:
    return "\033[38;5;%dm" % n if USE_COLOR else ""


def _sgr(code: str) -> str:
    return "\033[%sm" % code if USE_COLOR else ""


RESET = _sgr("0")
BOLD = _sgr("1")
DIM = _sgr("2")
REVERSE = _sgr("7")

DARK_GRAY = _fg(240)
SLATE_GRAY = _fg(66)
COOL_BLUE = _fg(69)
SKY_BLUE = _fg(117)
BRIGHT_CYAN = _fg(51)
ICE_WHITE = _fg(195)
FROST = _fg(159)
MIST = _fg(110)
STEEL = _fg(67)
LIGHT_GRAY = _fg(250)
OK_GREEN = _fg(41)                       # functional success marker only

ANSI_RE = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def paint(text: str, *codes: str) -> str:
    if not USE_COLOR or not codes:
        return text
    return "".join(codes) + text + RESET


def visible_len(text: str) -> int:
    return len(ANSI_RE.sub("", text))


def clip_ansi(text: str, limit: int) -> str:
    """Truncate to `limit` visible characters while keeping escape sequences intact."""
    result, visible, i = [], 0, 0
    while i < len(text):
        m = ANSI_RE.match(text, i)
        if m:
            result.append(m.group())
            i = m.end()
            continue
        if visible >= limit:
            break
        result.append(text[i])
        visible += 1
        i += 1
    return "".join(result) + RESET


def term_width() -> int:
    try:
        return max(40, shutil.get_terminal_size(fallback=(100, 30)).columns)
    except Exception:
        return 100


def out(text: str = "", end: str = "\n") -> None:
    sys.stdout.write(text + end)
    sys.stdout.flush()


def nap(seconds: float) -> None:
    if not FAST and seconds > 0:
        time.sleep(seconds)


def center(text: str, width: int | None = None) -> str:
    width = width or term_width()
    pad = max(0, (width - visible_len(text)) // 2)
    return " " * pad + text


def is_tty() -> bool:
    try:
        return sys.stdout.isatty() and not FAST
    except Exception:
        return False


def clear_screen() -> None:
    try:
        if sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[3J\033[H")
            sys.stdout.flush()
    except Exception:
        pass


def ok_tag() -> str:
    return paint("[ OK ]", BOLD, OK_GREEN)


def fail_tag() -> str:
    return paint("[FAIL]", BOLD, ICE_WHITE)


def info_tag() -> str:
    return paint("[ >> ]", COOL_BLUE)


def ok_line(message: str) -> None:
    out("%s %s" % (ok_tag(), paint(message, MIST)))


def fail_line(message: str) -> None:
    out("%s %s" % (fail_tag(), paint(message, ICE_WHITE)))


def info_line(message: str) -> None:
    out("%s %s" % (info_tag(), paint(message, SLATE_GRAY)))


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return "%d B" % n if unit == "B" else "%.1f %s" % (size, unit)
        size /= 1024.0
    return "%d B" % n


# --------------------------------------------------------------------------- #
#  ASCII branding (built from three bitmap fonts so every size stays consistent)
# --------------------------------------------------------------------------- #
_F57 = {   # 5 x 7 pixels
    "A": (" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "B": ("#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### "),
    "C": (" ####", "#    ", "#    ", "#    ", "#    ", "#    ", " ####"),
    "D": ("#### ", "#   #", "#   #", "#   #", "#   #", "#   #", "#### "),
    "E": ("#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####"),
    "H": ("#   #", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "I": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"),
    "K": ("#   #", "#  # ", "# #  ", "##   ", "# #  ", "#  # ", "#   #"),
    "L": ("#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"),
    "O": (" ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "),
    "P": ("#### ", "#   #", "#   #", "#### ", "#    ", "#    ", "#    "),
    "R": ("#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"),
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  "),
    "X": ("#   #", "#   #", " # # ", "  #  ", " # # ", "#   #", "#   #"),
    "Y": ("#   #", "#   #", " # # ", "  #  ", "  #  ", "  #  ", "  #  "),
    "Z": ("#####", "    #", "   # ", "  #  ", " #   ", "#    ", "#####"),
}
_F35 = {   # 3 x 5 pixels
    "A": (" # ", "# #", "###", "# #", "# #"),
    "B": ("## ", "# #", "## ", "# #", "## "),
    "C": (" ##", "#  ", "#  ", "#  ", " ##"),
    "D": ("## ", "# #", "# #", "# #", "## "),
    "E": ("###", "#  ", "## ", "#  ", "###"),
    "H": ("# #", "# #", "###", "# #", "# #"),
    "I": ("###", " # ", " # ", " # ", "###"),
    "K": ("# #", "# #", "## ", "# #", "# #"),
    "L": ("#  ", "#  ", "#  ", "#  ", "###"),
    "O": ("###", "# #", "# #", "# #", "###"),
    "P": ("###", "# #", "###", "#  ", "#  "),
    "R": ("## ", "# #", "## ", "# #", "# #"),
    "T": ("###", " # ", " # ", " # ", " # "),
    "X": ("# #", "# #", " # ", "# #", "# #"),
    "Y": ("# #", "# #", " # ", " # ", " # "),
    "Z": ("###", "  #", " # ", "#  ", "###"),
}


def _glyph(font: dict, ch: str, rows: int, width: int) -> tuple:
    if ch == " ":
        return tuple(" " * max(2, width - 1) for _ in range(rows))
    return font.get(ch.upper(), tuple("?" * width for _ in range(rows)))


def _pixel_rows(text: str, font: dict, rows: int, width: int, gap: int) -> list:
    glyphs = [_glyph(font, ch, rows, width) for ch in text]
    return [(" " * gap).join(g[r] for g in glyphs) for r in range(rows)]


def render_block(text: str, wide: bool = True) -> list:
    """Large 5x7 art. wide=True doubles each pixel horizontally."""
    px = "\u2588\u2588" if wide else "\u2588"
    gap = 2 if wide else 1
    lines = []
    for row in _pixel_rows(text, _F57, 7, 5, 1):
        lines.append(("".join(px if c == "#" else " " * len(px) for c in row)).replace(" " * 0, ""))
    if wide:                                   # re-space letters for the doubled pixels
        lines = []
        for r in range(7):
            parts = []
            for ch in text:
                g = _glyph(_F57, ch, 7, 5)[r]
                parts.append("".join(px if c == "#" else "  " for c in g))
            lines.append((" " * gap).join(parts))
    return lines


def render_half(text: str, font: dict, rows: int, width: int, gap: int = 1) -> list:
    """Half-block art: two pixel rows per text row."""
    pix = _pixel_rows(text, font, rows, width, gap)
    lines = []
    for r in range(0, rows, 2):
        top = pix[r]
        bot = pix[r + 1] if r + 1 < rows else " " * len(top)
        line = []
        for t, b in zip(top, bot):
            t_on, b_on = t != " ", b != " "
            line.append("\u2588" if t_on and b_on else "\u2580" if t_on else "\u2584" if b_on else " ")
        lines.append("".join(line).rstrip())
    return lines


GRADIENT_LARGE = [195, 159, 123, 117, 81, 75, 69]
GRADIENT_MEDIUM = [159, 117, 75, 69]
GRADIENT_SMALL = [117, 75, 67]


def _print_art(lines: list, gradient: list, width: int) -> None:
    block_w = max(len(l) for l in lines)
    pad = " " * max(0, (width - block_w) // 2)
    for i, line in enumerate(lines):
        out(pad + paint(line, BOLD, _fg(gradient[min(i, len(gradient) - 1)])))


ART_BLACK_ICE = (
    "██████╗░██╗░░░░░░█████╗░░█████╗░██╗░░██╗  ██╗░█████╗░███████╗",
    "██╔══██╗██║░░░░░██╔══██╗██╔══██╗██║░██╔╝  ██║██╔══██╗██╔════╝",
    "██████╦╝██║░░░░░███████║██║░░╚═╝█████═╝░  ██║██║░░╚═╝█████╗░░",
    "██╔══██╗██║░░░░░██╔══██║██║░░██╗██╔═██╗░  ██║██║░░██╗██╔══╝░░",
    "██████╦╝███████╗██║░░██║╚█████╔╝██║░╚██╗  ██║╚█████╔╝███████╗",
    "╚═════╝░╚══════╝╚═╝░░╚═╝░╚════╝░╚═╝░░╚═╝  ╚═╝░╚════╝░╚══════╝",
)
ART_THREAT_LAB = (
    "████████╗██╗░░██╗██████╗░███████╗░█████╗░████████╗  ██╗░░░░░░█████╗░██████╗░",
    "╚══██╔══╝██║░░██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝  ██║░░░░░██╔══██╗██╔══██╗",
    "░░░██║░░░███████║██████╔╝█████╗░░███████║░░░██║░░░  ██║░░░░░███████║██████╦╝",
    "░░░██║░░░██╔══██║██╔══██╗██╔══╝░░██╔══██║░░░██║░░░  ██║░░░░░██╔══██║██╔══██╗",
    "░░░██║░░░██║░░██║██║░░██║███████╗██║░░██║░░░██║░░░  ███████╗██║░░██║██████╦╝",
    "░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝░░░╚═╝░░░  ╚══════╝╚═╝░░╚═╝╚═════╝░",
)
ART_DIVIDER = "▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄▀▄"
ART_ZERO_DAY = (
    "▀█ █▀▀ █▀█ █▀█   █▀▄ ▄▀█ █▄█   █▀▀ ▀▄▀ █▀█ █░░ █▀█ █ ▀█▀",
    "█▄ ██▄ █▀▄ █▄█   █▄▀ █▀█ ░█░   ██▄ █░█ █▀▀ █▄▄ █▄█ █ ░█░",
)
GRADIENT_BIG = [195, 159, 117, 81, 75, 69]
GRADIENT_ZERO = [117, 75]


def _art_block(lines, gradient, width, reveal=0.0):
    block_w = max(len(l) for l in lines)
    pad = " " * max(0, (width - block_w) // 2)
    for i, line in enumerate(lines):
        out(pad + paint(line, BOLD, _fg(gradient[min(i, len(gradient) - 1)])))
        nap(reveal)


def _show_banner_fallback(width: int) -> None:
    """Compact bitmap-font banner for terminals narrower than the full-size art."""
    wide = width >= 98
    _print_art(render_block(TITLE_MAIN, wide=wide), GRADIENT_LARGE, width)
    out()
    _print_art(render_half(TITLE_SECONDARY, _F57, 7, 5), GRADIENT_MEDIUM, width)
    out()
    _print_art(render_half(TITLE_SUB, _F35, 5, 3), GRADIENT_SMALL, width)


ICE_RAMP = [195, 159, 123, 117, 81, 75, 69, 67]
DIVIDER_RAMP = [238, 240, 244, 66, 67, 66, 244, 240, 238]
ZERO_RAMP = [159, 117, 81, 75, 69]
META_PAIRS = (("SIEM", "SPLUNK-READY"), ("CAPTURE", "PCAPNG-READY"), ("DATA", "SYNTHETIC"), ("MODE", "TRAINING"))
META_SEP = "    "
META_PLAIN_LEN = len(META_SEP.join("%s: %s" % kv for kv in META_PAIRS))
PANEL_INNER = META_PLAIN_LEN + 6
NOISE_GLYPHS = "\u2591\u2592\u2593\u2588\u259A\u259E\u2596\u2597\u2598\u259D01"
LED_ROW = 5                                   # index of the LED row inside the metadata panel


def _gradient_row(line: str, row: int, rows: int, block_w: int, ramp: list, band=None,
                  noise: float = 0.0, rng=None) -> str:
    """Diagonal icy gradient for one art row; `band` adds a shimmer, `noise` a decrypt-style scramble."""
    pieces, buf, cur = [], [], None

    def flush():
        if buf:
            text = "".join(buf)
            pieces.append(paint(text, BOLD, _fg(cur)) if cur is not None else text)

    for c, ch in enumerate(line):
        if ch == " ":
            code = None
        elif noise and rng is not None and rng.random() < noise:
            ch, code = rng.choice(NOISE_GLYPHS), 240
        else:
            t = (c / max(1, block_w - 1)) * 0.7 + (row / max(1, rows - 1)) * 0.3
            code = ramp[min(len(ramp) - 1, int(t * len(ramp)))]
            if band is not None:
                d = abs(c - (band - row * 2))
                if d <= 1:
                    code = 231
                elif d <= 3:
                    code = 159
        if code != cur:
            flush()
            buf, cur = [], code
        buf.append(ch)
    flush()
    return "".join(pieces)


def _ribbon(segments, total: int, left: str, right: str) -> str:
    """HUD ribbon: corner, dashes and [ label ] chips spread to exactly `total` columns."""
    used = len(left) + len(right) + sum(len(s) + 4 for s, _ in segments)
    gaps = len(segments) + 1
    fill = max(gaps, total - used)
    base, extra = divmod(fill, gaps)
    lens = [base + (1 if i < extra else 0) for i in range(gaps)]
    text = paint(left, DARK_GRAY)
    for i, (label, code) in enumerate(segments):
        text += paint("\u2500" * lens[i], DARK_GRAY) + paint("[ ", DARK_GRAY) + paint(label, BOLD, _fg(code)) + paint(" ]", DARK_GRAY)
    return text + paint("\u2500" * lens[-1], DARK_GRAY) + paint(right, DARK_GRAY)


def _banner_lines(width: int, band=None, noise: float = 0.0, seed: int = 0, stamp: str = "--:--:--") -> list:
    rng = random.Random(seed)
    art_w = max(len(r) for r in ART_THREAT_LAB)
    lines = []

    def block(rows, ramp, scramble=False):
        bw = max(len(r) for r in rows)
        pad = " " * max(0, (width - bw) // 2)
        for i, r in enumerate(rows):
            lines.append(pad + _gradient_row(r, i, len(rows), bw, ramp, band, noise if scramble else 0.0, rng))

    pad_art = " " * max(0, (width - art_w) // 2)
    lines.append(pad_art + _ribbon([("SOC RANGE", 117), ("ZERO-DAY // SECTOR 0", 51), ("TRAINING ONLY", 75)], art_w, "\u250C\u2500", "\u2500\u2510"))
    lines.append("")
    block(ART_BLACK_ICE, ICE_RAMP, True)
    lines.append("")
    block(ART_THREAT_LAB, ICE_RAMP, True)
    lines.append("")
    block((ART_DIVIDER,), DIVIDER_RAMP)
    lines.append("")
    block(ART_ZERO_DAY, ZERO_RAMP, True)
    lines.append("")
    block((ART_DIVIDER,), DIVIDER_RAMP)
    lines.append("")
    lines.append(pad_art + _ribbon([("NODE soc-01", 75), ("LINK ISOLATED // SIM", 117), ("UTC %s" % stamp, 51)], art_w, "\u2514\u2500", "\u2500\u2518"))
    return lines


def _repaint(lines: list, count: int) -> None:
    out("\033[%dA" % count, end="")
    for line in lines:
        out("\r\033[2K" + line)


def _shimmer(width: int, count: int, stamp: str) -> None:
    """One bright sweep across the printed banner."""
    widest = max(len(r) for r in ART_THREAT_LAB)
    for pos in range(-6, widest + 14, 3):
        _repaint(_banner_lines(width, band=pos, stamp=stamp), count)
        time.sleep(0.016)
    _repaint(_banner_lines(width, stamp=stamp), count)


def _decrypt(width: int, count: int, stamp: str) -> None:
    """Scrambled glyph noise resolving into the real art, like a decrypting stream."""
    for step, noise in enumerate((0.85, 0.65, 0.45, 0.28, 0.14, 0.05)):
        _repaint(_banner_lines(width, noise=noise, seed=step + 1, stamp=stamp), count)
        time.sleep(0.07)
    _repaint(_banner_lines(width, stamp=stamp), count)


def _range_id() -> str:
    h = hashlib.sha256((CSV_SHA256 + PCAP_SHA256).encode()).hexdigest()[:8].upper()
    return "%s-%s" % (h[:4], h[4:])


def _session_id() -> str:
    if "session_id" not in _CACHE:
        _CACHE["session_id"] = os.urandom(3).hex()
    return _CACHE["session_id"]


def _meta_panel(width: int, leds_on: int = 4) -> list:
    inner = PANEL_INNER
    border = lambda s: paint(s, SLATE_GRAY)

    def row(content: str) -> str:
        pad = max(0, inner - visible_len(content))
        left = pad // 2
        return border("\u2551") + " " * left + content + " " * (pad - left) + border("\u2551")

    def sep() -> str:
        return border("\u2560" + "\u2550" * inner + "\u2563")

    title = " \u25E2 BLACKICE // ZERO-DAY EXPLOIT // TRAINING RANGE \u25E3  v%s " % APP_VERSION
    top = border("\u2554\u2550") + paint(title, BOLD, SKY_BLUE) + border("\u2550" * max(0, inner - 1 - len(title)) + "\u2557")
    dev = paint("developed by ", DARK_GRAY) + paint(AUTHOR, BOLD, BRIGHT_CYAN)
    meta = META_SEP.join(paint(k + ": ", SLATE_GRAY) + paint(v, BOLD, SKY_BLUE) for k, v in META_PAIRS)
    leds = []
    for i, (label, value) in enumerate((("DATASET", "%d events" % EXPECTED_EVENTS), ("CAPTURE", "%d frames" % EXPECTED_FRAMES),
                                        ("SPLUNK", "index=main"), ("SANDBOX", "isolated"))):
        led = paint("\u25CF", BOLD, BRIGHT_CYAN) if i < leds_on else paint("\u25CB", DARK_GRAY)
        leds.append("%s %s %s" % (led, paint(label, BOLD, SLATE_GRAY), paint(value, MIST)))
    ids = paint("  \u00B7  ", DARK_GRAY).join((
        paint("range-id ", DARK_GRAY) + paint(_range_id(), STEEL),
        paint("csv ", DARK_GRAY) + paint(CSV_SHA256[:8], STEEL),
        paint("pcapng ", DARK_GRAY) + paint(PCAP_SHA256[:8], STEEL),
        paint("session ", DARK_GRAY) + paint(_session_id(), STEEL)))
    disc = paint("All data is SYNTHETIC - for authorized security-training use only.", MIST)
    utc = dt.datetime.now(dt.timezone.utc).strftime("%H:%M:%S")
    sess = (paint("operator ", DARK_GRAY) + paint("%s@%s" % (PROMPT_USER, PROMPT_HOST), SLATE_GRAY) +
            paint("  \u00B7  %s  \u00B7  Python %s  \u00B7  UTC %s" % (platform.system(), platform.python_version(), utc), DARK_GRAY))
    bottom = border("\u255A" + "\u2550" * inner + "\u255D")
    rows = [top, row(dev), row(""), row(meta), sep(), row("  ".join(leds)), row(ids), sep(), row(disc), row(sess), bottom]
    pad = " " * max(0, (width - (inner + 2)) // 2)
    return [pad + r for r in rows]


def show_banner() -> None:
    width = term_width()
    need = max(len(l) for l in ART_THREAT_LAB + ART_BLACK_ICE + (ART_DIVIDER,) + ART_ZERO_DAY) + 2
    tty = is_tty()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%H:%M:%S")
    out()
    if width >= need:
        if tty:
            lines = _banner_lines(width, noise=1.0, seed=0, stamp=stamp)
            for line in lines:
                out(line)
                time.sleep(0.025)
            _decrypt(width, len(lines), stamp)
            _shimmer(width, len(lines), stamp)
        else:
            for line in _banner_lines(width, stamp=stamp):
                out(line)
    else:
        _show_banner_fallback(width)
    out()
    if width >= PANEL_INNER + 6:
        leds = 0 if tty else 4
        panel = _meta_panel(width, leds)
        for line in panel:
            out(line)
            nap(0.06 if tty else 0.0)
        if tty:
            n = len(panel)
            for k in range(1, 5):
                time.sleep(0.18)
                out("\033[%dA" % (n - LED_ROW), end="")
                out("\r\033[2K" + _meta_panel(width, k)[LED_ROW], end="")
                out("\033[%dB\r" % (n - LED_ROW), end="")
    else:
        out(center(paint("developed by ", DARK_GRAY) + paint(AUTHOR, BOLD, BRIGHT_CYAN), width))
        out()
        meta = META_SEP.join(paint(k + ": ", SLATE_GRAY) + paint(v, SKY_BLUE) for k, v in META_PAIRS)
        out(center(meta, width))
        out()
        out(center(paint("All data is SYNTHETIC - for authorized security-training use only.", DARK_GRAY), width))
    out()


SPINNER = "\u280B\u2819\u2839\u2838\u283C\u2834\u2826\u2827\u2807\u280F"
SPARK = "\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588"


def mini_bar(frac: float, width: int = 16) -> str:
    n = int(round(min(1.0, max(0.0, frac)) * width))
    return paint("\u25B0" * n, COOL_BLUE) + paint("\u25B1" * (width - n), DARK_GRAY)


def _typed(text: str, *codes: str, delay: float = 0.008) -> None:
    if is_tty():
        for ch in text:
            out(paint(ch, *codes), end="")
            time.sleep(delay)
    else:
        out(paint(text, *codes), end="")


def load_step(message: str, delay: float = 0.38, detail: str = "", action=None,
              index: int = 0, total: int = 0, lead: int = 0) -> bool:
    """One boot line: optional real check, animated spinner/bar/hex stream (+ boot gauge), then [ OK ] / [FAIL]."""
    error = None
    t0 = time.monotonic()
    if action is not None:
        try:
            action()
        except Exception as exc:
            error = str(exc) or type(exc).__name__
    tty = is_tty()
    two = total > 0
    if tty:
        duration = max(delay * 0.8, 0.4)
        limit = term_width() - 1
        rng = random.Random(index * 7919 + len(message))
        hexes, last, drawn = [], 0.0, False
        while True:
            el = time.monotonic() - t0
            if el >= duration:
                break
            if el - last > 0.07:
                hexes = (hexes + ["%04x" % rng.randrange(65536)])[-6:]
                last = el
            spin = SPINNER[int(el * 16) % len(SPINNER)]
            counter = paint("%2d/%d " % (index, total), DARK_GRAY) if total else ""
            l1 = "%s %s%s  %s %s  %s  %s" % (
                paint("[ %s ]" % spin, BOLD, BRIGHT_CYAN), counter, paint(message, SKY_BLUE),
                mini_bar(el / duration), paint("%3d%%" % int(100 * el / duration), SLATE_GRAY),
                paint(detail, DARK_GRAY), paint(" ".join(hexes), STEEL))
            if two:
                overall = (index - 1 + min(1.0, el / duration)) / total
                link = "".join(SPARK[int(abs(math.sin(el * 5 + k * 0.8)) * 7.99)] for k in range(16))
                l2 = "      %s %s %s   %s %s   %s" % (
                    paint("boot", SLATE_GRAY), bar_text(overall, 26), paint("%3d%%" % int(overall * 100), BOLD, BRIGHT_CYAN),
                    paint("signal", SLATE_GRAY), paint(link, COOL_BLUE),
                    paint("modules online %d/%d" % (index - 1, total), DARK_GRAY))
                if drawn:
                    out("\033[2A", end="")
                out("\r\033[2K" + clip_ansi(l1, limit))
                out("\r\033[2K" + clip_ansi(l2, limit))
                drawn = True
            else:
                out("\r\033[2K" + clip_ansi(l1, limit), end="")
            time.sleep(0.04)
        out("\033[2A\r\033[J" if (two and drawn) else "\r\033[2K", end="")
    took = time.monotonic() - t0
    if error:
        fail_line("%s - %s" % (message, error))
        return False
    lead_w = max(lead, len(message) + 2)
    dots = " " + "\u00B7" * (lead_w - len(message) - 1)
    tail = paint(dots, DARK_GRAY)
    if detail:
        room = max(0, term_width() - 1 - (6 + 1 + lead_w + 1 + (8 if tty else 0)))
        shown = detail if len(detail) <= room else detail[: max(0, room - 1)] + "\u2026"
        tail += " " + paint(shown, SLATE_GRAY)
    if tty:
        tail += "  " + paint("%.1fs" % took, DARK_GRAY)
    out(clip_ansi("%s %s%s" % (ok_tag(), paint(message, MIST), tail), term_width() - 1))
    return True


def _check_integrity() -> None:
    build_csv_bytes()
    build_pcapng_bytes()


def _check_index() -> None:
    if len(load_rows()) - 1 != EXPECTED_EVENTS or len(load_frames()) != EXPECTED_FRAMES:
        raise DataIntegrityError("event/frame count differs from the reference dataset")


def _check_stage_map() -> None:
    known = set(int(r["Event_ID"]) for r in rows_as_dicts())
    for ph in PHASES.values():
        for _tech, _text, ids in ph["steps"]:
            if not set(ids) <= known:
                raise DataIntegrityError("stage map references an unknown Event_ID")


def _display_detail() -> str:
    size = shutil.get_terminal_size(fallback=(100, 30))
    return "terminal %dx%d, 256-color %s, unicode box drawing" % (size.columns, size.lines, "on" if USE_COLOR else "off")


def _mitre_detail() -> str:
    techniques = set(s[0] for ph in PHASES.values() for s in ph["steps"])
    tactics = set(re.findall(r"TA\d{4}", " ".join(ph["tactic"] for ph in PHASES.values())))
    return "%d techniques across %d tactics" % (len(techniques), len(tactics))


def _session_handshake() -> None:
    """Operator / range identification lines, typed out like a secure console login."""
    rows = (
        ("operator", "%s@%s" % (PROMPT_USER, PROMPT_HOST), "clearance TRAINING"),
        ("range", "ZERO-DAY EXPLOIT", "id %s" % _range_id()),
        ("integrity", "csv %s.. pcapng %s.." % (CSV_SHA256[:8], PCAP_SHA256[:8]), "re-verified during boot"),
    )
    for label, value, note in rows:
        out("  ", end="")
        _typed("\u27EB ", BOLD, COOL_BLUE)
        _typed("%-10s" % label, BOLD, SLATE_GRAY)
        _typed(value, BOLD, SKY_BLUE)
        _typed("  \u00B7  " + note, DARK_GRAY)
        out()
        nap(0.12)
    out()


def startup_sequence() -> None:
    clear_screen()
    show_banner()
    _session_handshake()
    n_spl = sum(len(g[2]) for g in SPL_LIBRARY)
    n_ws = sum(len(g[2]) for g in WS_LIBRARY) + 3
    n_decoys = sum(len(ph["decoys"]) for ph in PHASES.values())
    steps = (
        ("Loading event raw log baseline", 0.9, "%d raw log records, Raw_Log kept as the first field" % EXPECTED_EVENTS, None),
        ("Loading operation codenames", 0.7, "lifecycle stages mapped to MITRE ATT&CK", None),
        ("Loading Splunk attack dataset engine", 1.0, "index=main, Event_Time %m/%d/%Y %H:%M, CSV CRLF", None),
        ("Loading SPL + Wireshark query libraries", 0.9, "%d SPL queries, %d display filters, live hit counters" % (n_spl, n_ws), None),
        ("Preparing pcapng packet forge", 1.0, "SHB + IDB + %d EPB serializer, microsecond clock" % EXPECTED_FRAMES, None),
        ("Verifying embedded dataset integrity (SHA-256)", 1.1,
         "csv %s.. / pcapng %s.." % (CSV_SHA256[:8], PCAP_SHA256[:8]), _check_integrity),
        ("Indexing events and frames", 0.8, "Event_ID <-> pcapng packet comments", _check_index),
        ("Mapping MITRE ATT&CK matrix", 0.7, _mitre_detail(), _check_stage_map),
        ("Arming false-positive guard", 0.6, "%d approved/benign decoys kept out of escalation" % n_decoys, None),
        ("Calibrating threat-index model", 0.6, "weights Critical 10, High 7, Medium 4, Low 1", None),
        ("Arming SIEM ingest simulator", 0.7, 'index=main source="*zero_day_attack_dataset_splunk.csv"', None),
        ("Resolving workspace root", 0.6, resolve_root(), None),
        ("Binding capture interface eth0", 0.7, "link-type EN10MB, snaplen 262144, promiscuous", None),
        ("Initializing Icescape display", 0.6, _display_detail(), None),
    )
    total = len(steps)
    lead = max(len(s[0]) for s in steps) + 2
    width = term_width()
    out("  " + paint("BOOT SEQUENCE", BOLD, SKY_BLUE) + " " + paint("\u2500" * max(8, min(width, 100) - 36), DARK_GRAY) +
        paint(" %d modules" % total, SLATE_GRAY))
    boot_t0 = time.monotonic()
    online = 0
    for i, (msg, delay, detail, action) in enumerate(steps, 1):
        if load_step(msg, delay, detail, action, i, total, lead):
            online += 1
    summary = "%d/%d modules online" % (online, total)
    if online != total:
        summary += "  \u00B7  %d degraded" % (total - online)
    if is_tty():
        summary += "  \u00B7  boot %.1fs" % (time.monotonic() - boot_t0)
    out()
    out("  " + bar_text(1.0 if online == total else online / float(total), 24) + "  " + paint(summary, BOLD, BRIGHT_CYAN))
    posture = "READY" if online == total else "DEGRADED"
    out("  " + paint("posture ", SLATE_GRAY) + paint(posture, BOLD, BRIGHT_CYAN) +
        paint("  \u00B7  integrity %s  \u00B7  decoys armed %d  \u00B7  isolated sandbox" % (
            "VERIFIED" if online == total else "CHECK", n_decoys), DARK_GRAY))
    out()
    chip = " " + paint(" SYSTEM READY ", BOLD, REVERSE, BRIGHT_CYAN) + "   "
    text = "BLACKICE THREAT LAB ONLINE"
    if is_tty():
        out(chip, end="")
        for ch in text:
            out(paint(ch, BOLD, SKY_BLUE), end="")
            time.sleep(0.03)
        out()
    else:
        out(chip + paint(text, BOLD, SKY_BLUE))
    out("  " + paint(">", COOL_BLUE) + paint(" Type ", SLATE_GRAY) + paint("help", BRIGHT_CYAN) +
        paint(" to list commands.", SLATE_GRAY))
    out("  " + paint(">", COOL_BLUE) + paint(" Type ", SLATE_GRAY) + paint("sudo ./threat-sim --run", BRIGHT_CYAN) +
        paint(" to build the attack dataset.", SLATE_GRAY))


# --------------------------------------------------------------------------- #
#  Embedded synthetic data  ->  rows / frames
# --------------------------------------------------------------------------- #
class DataIntegrityError(RuntimeError):
    pass


class Frame(object):
    __slots__ = ("no", "ts_us", "comment", "raw")

    def __init__(self, no: int, ts_us: int, comment: bytes, raw: bytes) -> None:
        self.no = no
        self.ts_us = ts_us
        self.comment = comment
        self.raw = raw


_CACHE: dict = {}


def load_rows() -> list:
    """CSV rows (header first) decoded from the embedded dataset."""
    if "rows" not in _CACHE:
        try:
            _CACHE["rows"] = json.loads(zlib.decompress(base64.b64decode("".join(_CSV_B64))).decode("utf-8"))
        except Exception as exc:
            raise DataIntegrityError("embedded CSV payload is damaged: %s" % exc)
    return _CACHE["rows"]


def load_frames() -> list:
    """Frame objects decoded from the embedded packet table."""
    if "frames" not in _CACHE:
        try:
            blob = zlib.decompress(base64.b64decode("".join(_PCAP_B64)))
            (count,) = struct.unpack_from("<I", blob, 0)
            pos, frames = 4, []
            for i in range(count):
                ts_us, clen, dlen = struct.unpack_from("<QHH", blob, pos)
                pos += 12
                comment = blob[pos:pos + clen]
                pos += clen
                raw = blob[pos:pos + dlen]
                pos += dlen
                frames.append(Frame(i + 1, ts_us, comment, raw))
            if pos != len(blob):
                raise ValueError("trailing bytes in frame table")
        except DataIntegrityError:
            raise
        except Exception as exc:
            raise DataIntegrityError("embedded packet payload is damaged: %s" % exc)
        _CACHE["frames"] = frames
    return _CACHE["frames"]


def build_csv_bytes() -> bytes:
    """Serialize the dataset as a valid CSV (CRLF records, RFC-4180 quoting)."""
    buf = io.StringIO(newline="")
    csv.writer(buf, lineterminator="\r\n").writerows(load_rows())
    data = buf.getvalue().encode("utf-8")
    if hashlib.sha256(data).hexdigest() != CSV_SHA256:
        raise DataIntegrityError("CSV serialization does not match the reference digest")
    return data


def build_pcapng_bytes() -> bytes:
    """Serialize the frame table as a little-endian pcapng stream: SHB + IDB + 735 EPBs."""
    frames = load_frames()
    out_buf = bytearray()
    out_buf += struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)        # SHB
    out_buf += struct.pack("<IIHHI", 1, 40, 1, 0, 0)                                      # IDB (Ethernet)
    out_buf += struct.pack("<HH4s", 2, 4, b"eth0")                                        # if_name
    out_buf += struct.pack("<HHB3x", 9, 1, 6)                                             # if_tsresol = 1e-6
    out_buf += struct.pack("<HH", 0, 0) + struct.pack("<I", 40)                           # opt_endofopt + length
    for f in frames:
        pad_d = (len(f.raw) + 3) & ~3
        pad_c = (len(f.comment) + 3) & ~3
        total = 28 + pad_d + 4 + pad_c + 4 + 4
        out_buf += struct.pack("<IIIIIII", 6, total, 0, f.ts_us >> 32, f.ts_us & 0xFFFFFFFF, len(f.raw), len(f.raw))
        out_buf += f.raw + b"\0" * (pad_d - len(f.raw))
        out_buf += struct.pack("<HH", 1, len(f.comment)) + f.comment + b"\0" * (pad_c - len(f.comment))   # opt_comment
        out_buf += struct.pack("<HH", 0, 0) + struct.pack("<I", total)
    data = bytes(out_buf)
    if hashlib.sha256(data).hexdigest() != PCAP_SHA256:
        raise DataIntegrityError("pcapng serialization does not match the reference digest")
    return data


def rows_as_dicts() -> list:
    rows = load_rows()
    header = rows[0]
    return [dict(zip(header, r)) for r in rows[1:]]


# --------------------------------------------------------------------------- #
#  Workspace / file system
# --------------------------------------------------------------------------- #
def resolve_root() -> str:
    env = os.environ.get("BLACKICE_ROOT")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if os.name == "nt":
        return "C:\\" + ROOT_DIRNAME
    for cand in ("/media/sf_C_DRIVE", "/mnt/sf_C_DRIVE", "/media/sf_C_Drive"):   # VirtualBox shared C:
        if os.path.isdir(cand) and os.access(cand, os.W_OK):
            return os.path.join(cand, ROOT_DIRNAME)
    return os.path.join(os.getcwd(), ROOT_DIRNAME)


class Session(object):
    def __init__(self) -> None:
        self.root = resolve_root()
        self.runs = 0
        self.last_run = None
        self.last_capture_frames = 0
        self.last_error = None

    @property
    def dataset_dir(self) -> str:
        return os.path.join(self.root, DIR_DATASET)

    @property
    def packet_dir(self) -> str:
        return os.path.join(self.root, DIR_PACKET)

    @property
    def csv_path(self) -> str:
        return os.path.join(self.dataset_dir, CSV_NAME)

    @property
    def pcap_path(self) -> str:
        return os.path.join(self.packet_dir, PCAP_NAME)


def scaffold(session: Session) -> bool:
    try:
        for path in (session.root, session.dataset_dir, session.packet_dir):
            existed = os.path.isdir(path)
            os.makedirs(path, exist_ok=True)
            ok_line("%s %s" % ("Directory ready  " if existed else "Directory created", path))
        return True
    except OSError as exc:
        fail_line("Cannot scaffold workspace %s: %s" % (session.root, exc))
        session.last_error = str(exc)
        return False


def write_atomic(path: str, data: bytes) -> None:
    tmp = path + ".tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_csv(path: str) -> dict:
    info = {"exists": os.path.isfile(path), "size": 0, "records": None, "sha_ok": False}
    if not info["exists"]:
        return info
    info["size"] = os.path.getsize(path)
    try:
        info["sha_ok"] = sha256_file(path) == CSV_SHA256
        with open(path, newline="", encoding="utf-8") as fh:
            info["records"] = max(0, sum(1 for _ in csv.reader(fh)) - 1)
    except Exception:
        pass
    return info


def inspect_pcapng(path: str) -> dict:
    info = {"exists": os.path.isfile(path), "size": 0, "frames": None, "sha_ok": False}
    if not info["exists"]:
        return info
    info["size"] = os.path.getsize(path)
    try:
        info["sha_ok"] = sha256_file(path) == PCAP_SHA256
        with open(path, "rb") as fh:
            data = fh.read()
        pos, epb = 0, 0
        while pos + 12 <= len(data):
            btype, blen = struct.unpack_from("<II", data, pos)
            if blen < 12 or pos + blen > len(data):
                epb = None
                break
            if btype == 6:
                epb += 1
            pos += blen
        info["frames"] = epb
    except Exception:
        pass
    return info


def write_dataset(session: Session) -> None:
    data = build_csv_bytes()
    write_atomic(session.csv_path, data)
    if sha256_file(session.csv_path) != CSV_SHA256:
        raise DataIntegrityError("CSV verification failed after write")
    ok_line("Wrote %s  (%d events, %s)" % (os.path.join(DIR_DATASET, CSV_NAME), EXPECTED_EVENTS, human_size(len(data))))


def write_packets(session: Session) -> None:
    data = build_pcapng_bytes()
    write_atomic(session.pcap_path, data)
    if sha256_file(session.pcap_path) != PCAP_SHA256:
        raise DataIntegrityError("pcapng verification failed after write")
    ok_line("Wrote %s  (%d frames, %s)" % (os.path.join(DIR_PACKET, PCAP_NAME), EXPECTED_FRAMES, human_size(len(data))))


# --------------------------------------------------------------------------- #
#  Progress bars
# --------------------------------------------------------------------------- #
PARTIAL_BLOCKS = " \u258F\u258E\u258D\u258C\u258B\u258A\u2589"
BAR_RAMP = [60, 67, 68, 69, 75, 81, 117, 159]


def bar_text(frac: float, width: int = 36, tick=None) -> str:
    """Smooth gradient bar (1/8-cell precision). tick in [0,1) moves a bright glint over the fill."""
    frac = min(1.0, max(0.0, frac))
    total = int(frac * width * 8 + 1e-9)
    full, part = divmod(total, 8)
    glint = None if tick is None else int((tick % 1.0) * (width + 8)) - 4
    cells = []
    for i in range(width):
        if i < full:
            ch = "\u2588"
        elif i == full and part:
            ch = PARTIAL_BLOCKS[part]
        else:
            cells.append(paint("\u2591", DARK_GRAY))
            continue
        code = BAR_RAMP[min(len(BAR_RAMP) - 1, int(i / width * len(BAR_RAMP)))]
        if glint is not None and abs(i - glint) <= 1 and i < full:
            code = 231
        cells.append(paint(ch, _fg(code)))
    return "".join(cells)


def draw_bar(frac: float, label: str, width: int = 36) -> None:
    line = "  %s %s  %s" % (bar_text(frac, width), paint("%3d%%" % int(round(frac * 100)), BOLD, BRIGHT_CYAN),
                           paint(label, SKY_BLUE))
    out(("\r\033[2K" if sys.stdout.isatty() else "") + clip_ansi(line, term_width() - 1), end="")


LIFECYCLE = [
    # (phase, detail, relative duration)
    ("RECONNAISSANCE", "203.0.113.50 probes /api/v1/*, fingerprinting, chaff flood", 1.0),
    ("DELIVERY", "HR-lure phishing, ARP gateway spoof, tampered update.exe", 1.0),
    ("EXPLOITATION", "Eclipse-RCE POST /api/v1/gateway, SQLi bypass, stored XSS", 1.4),
    ("C2 + CREDENTIALS", "reverse shell :4444, Mimikatz, svc_dbadmin SSH brute force", 1.3),
    ("PRIVILEGE ESCALATION", "sudo find -exec /bin/sh, root shell, gh0st_rootkit.ko", 1.1),
    ("LATERAL MOVEMENT", "password spray, MS08-067 SMB/445 sweep, internal phish", 1.1),
    ("EXFILTRATION", "430 MB staged and sent to 203.0.113.199:443", 1.2),
    ("IMPACT", "defacement, log wipe, DROP DATABASE, ransomware, kernel panic", 1.3),
]


# Per-stage detail: kill-chain stage, MITRE technique, what happens, the dataset Event_IDs that prove it,
# the hunting queries to run (Qnn = SPL library, Wnn = Wireshark filter library) and the approved / benign
# events interleaved in the same window (`decoys`, the false-positive guard).
PHASES = OrderedDict([
    ("RECONNAISSANCE", {"short": "RECON", "kc": "Reconnaissance", "tactic": "TA0043 Reconnaissance",
                        "hunt": (("Q04", "Q13", "Q14"), ("W07", "W14")), "decoys": [7, 8, 12, 16, 22, 25], "steps": [
        ("T1595", "Probe GET /api/v1/health from 203.0.113.50", [11]),
        ("T1595", "Auth-endpoint probe with custom debug header", [13]),
        ("T1595", "OS/server fingerprint of the API gateway + intel match", [14, 15]),
        ("T1595", "Request-flood chaff on /public/assets/ (500 req/s)", [21]),
    ]}),
    ("DELIVERY", {"short": "DELIVERY", "kc": "Delivery", "tactic": "TA0001 Initial Access",
                  "hunt": (("Q16",), ("W22", "W29")), "decoys": [27, 31], "steps": [
        ("T1566", "Spoofed HR password-reset lure with executable attachment", [26]),
        ("T1557.002", "ARP gateway identity override by non-VRRP MAC", [28]),
        ("T1204.002", "Tampered update.exe (trojan + rootkit) allowed by proxy", [29]),
    ]}),
    ("EXPLOITATION", {"short": "EXPLOIT", "kc": "Exploitation", "tactic": "TA0001 Initial Access / TA0002 Execution",
                      "hunt": (("Q11", "Q13", "Q14"), ("W15", "W16", "W18", "W19")), "decoys": [], "steps": [
        ("T1190", "Eclipse-RCE: POST /api/v1/gateway with NOP-sled shellcode", [36]),
        ("T1595", "Method enumeration: PUT PATCH HEAD OPTIONS TRACE QUERY", [37, 38, 39, 40, 42, 44]),
        ("T1190", "SQL injection authentication bypass on /login.php", [43]),
        ("T1539", "Stored XSS on /comment.php steals session cookies", [45]),
    ]}),
    ("C2 + CREDENTIALS", {"short": "C2+CRED", "kc": "Command & Control",
                          "tactic": "TA0011 Command and Control / TA0006 Credential Access",
                          "hunt": (("Q05", "Q07", "Q10"), ("W08", "W09", "W10", "W20")), "decoys": [57], "steps": [
        ("T1071.001", "Trojan reverse shell calls back to 203.0.113.199:4444", [32]),
        ("T1572", "HTTPS CONNECT tunnel to the same C2 allowed", [41]),
        ("T1003.001", "Mimikatz dumps LSASS credential material", [33]),
        ("T1110.001", "SSH brute force on svc_dbadmin from 203.0.113.77 x10", list(range(46, 56))),
        ("T1078", "SSH login accepted for svc_dbadmin from external IP", [56]),
    ]}),
    ("PRIVILEGE ESCALATION", {"short": "PRIVESC", "kc": "Installation",
                              "tactic": "TA0004 Privilege Escalation / TA0005 Defense Evasion",
                              "hunt": (("Q07", "Q12", "Q18"), ("W24", "W32")), "decoys": [78], "steps": [
        ("T1548.003", "sudo find -exec /bin/sh -i spawns a root shell", [60]),
        ("T1059.004", "Root shell confirmed (uid/euid 0)", [61]),
        ("T1552.001", "db_credentials.json read via cat and Python", [83, 84]),
        ("T1014", "Kernel rootkit gh0st_rootkit.ko loaded via insmod", [79]),
    ]}),
    ("LATERAL MOVEMENT", {"short": "LATERAL", "kc": "Actions on Objectives", "tactic": "TA0008 Lateral Movement",
                          "hunt": (("Q08", "Q17", "Q19"), ("W04", "W05", "W11", "W13")), "decoys": [75], "steps": [
        ("T1110.003", "Password spraying over SSH/Kerberos (EventID 4771)", [58]),
        ("T1046", "SYN flood / multi-port scan (80,443,8080,22,3389,5432)", [77]),
        ("T1534", "Internal phishing blast from compromised svc_dbadmin", [80]),
        ("T1078", "Database login with leaked svc_dbadmin credentials", [85]),
        ("T1210", "SMB/445 sweep with Conficker MS08-067 exploit", [87]),
    ]}),
    ("EXFILTRATION", {"short": "EXFIL", "kc": "Actions on Objectives", "tactic": "TA0009 Collection / TA0010 Exfiltration",
                      "hunt": (("Q05", "Q06", "Q09"), ("W06", "W08", "W12")), "decoys": [], "steps": [
        ("T1074.001", "PostgreSQL data dir archived: db_dump_confidential.tar.gz", [89]),
        ("T1041", "Covert channel to 203.0.113.199:443 (SYN, SYN-ACK, ACK)", [90, 91, 92]),
        ("T1041", "430 MB exfiltrated in 90 s, outbound threshold exceeded", [93]),
        ("T1041", "Channel torn down (FIN,ACK and final ACK from C2)", [94, 95]),
    ]}),
    ("IMPACT", {"short": "IMPACT", "kc": "Actions on Objectives", "tactic": "TA0040 Impact",
                "hunt": (("Q07", "Q22"), ("W23", "W25")), "decoys": [], "steps": [
        ("T1491.002", "index.html overwritten with the APT-99 message", [81]),
        ("T1070.002", "/var/log wiped, shell history cleared, auditd stopped", [82]),
        ("T1485", "DROP DATABASE production", [86]),
        ("T1486", "MBR overwritten and mass file encryption", [88]),
        ("T1529", "Kernel fault 0xBAD000FF, sysrq forced crash, kernel panic", [96, 97, 98, 99, 100]),
    ]}),
])

MICRO_STATUS = {
    "RECONNAISSANCE": ("GET /api/v1/health", "GET /api/v1/auth", "TCP window fingerprint", "chaff SYN 198.51.100.0/24"),
    "DELIVERY": ("SMTP hr-update-portal.com", "ARP reply 52:54:00:12:34:56", "update.exe staged", "lure opened by user"),
    "EXPLOITATION": ("POST /api/v1/gateway", "Eclipse-Payload header", "SQLi ' OR 1=1", "stored XSS cookie theft"),
    "C2 + CREDENTIALS": ("SYN 203.0.113.199:4444", "lsass dump via Mimikatz", "SSH 203.0.113.77 -> :22", "svc_dbadmin accepted"),
    "PRIVILEGE ESCALATION": ("sudo find -exec /bin/sh", "uid=0 root shell", "insmod gh0st_rootkit.ko", "hidden module loaded"),
    "LATERAL MOVEMENT": ("password spray", "SYN sweep :445", "MS08-067 NetAPI probe", "internal phish blast"),
    "EXFILTRATION": ("tar db_dump_confidential", "CONNECT 203.0.113.199:443", "BytesSent=450971520", "FIN covert channel"),
    "IMPACT": ("web defacement", "log wipe / shred", "DROP DATABASE", "ransomware + kernel panic"),
}
THREAT_LEVELS = ("LOW", "GUARDED", "ELEVATED", "ELEVATED", "HIGH", "HIGH", "SEVERE", "CRITICAL")
SEV_SHORT = {"Critical": "Crit", "High": "High", "Medium": "Med", "Low": "Low", "Informational": "Info"}
SEV_WEIGHT = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1, "Informational": 0}
PANEL_LINES = 6


def _rows_by_id() -> dict:
    if "rows_by_id" not in _CACHE:
        _CACHE["rows_by_id"] = {int(r["Event_ID"]): r for r in rows_as_dicts()}
    return _CACHE["rows_by_id"]


def _event_frames() -> dict:
    if "event_frames" not in _CACHE:
        mapping: dict = {}
        for f in load_frames():
            m = re.match(rb"\[Event_ID=(\d+)", f.comment)
            if m:
                mapping.setdefault(int(m.group(1)), []).append(f.no)
        _CACHE["event_frames"] = mapping
    return _CACHE["event_frames"]


def _frames_of(ids) -> list:
    mapping = _event_frames()
    return [n for i in sorted(set(ids)) for n in mapping.get(i, [])]


def _fmt_ids(ids) -> str:
    ids = sorted(set(ids))
    parts, i = [], 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        parts.append(str(ids[i]) if i == j else "%d-%d" % (ids[i], ids[j]))
        i = j + 1
    return ",".join(parts)


def _fmt_frames(frames: list) -> str:
    if not frames:
        return "no frames"
    lo, hi = min(frames), max(frames)
    if hi - lo + 1 == len(frames):
        return "%d fr #%d-%d" % (len(frames), lo, hi) if len(frames) > 1 else "1 fr #%d" % lo
    return "%d fr" % len(frames)


def _host_name(host: str) -> str:
    return host.split(" (")[0].strip()


def _uniq(values, skip=("N/A", "")) -> list:
    seen = []
    for v in values:
        if v not in skip and v not in seen:
            seen.append(v)
    return seen


def _short_list(values: list, limit: int = 2, clip: int = 26) -> str:
    if not values:
        return "n/a"
    text = ", ".join(v if len(v) <= clip else v[: clip - 1] + "\u2026" for v in values[:limit])
    return text + (" +%d" % (len(values) - limit) if len(values) > limit else "")


def _step_meta(ids) -> str:
    by_id = _rows_by_id()
    rows = [by_id[i] for i in ids if i in by_id]
    iocs = _uniq(r["IOC"] for r in rows)
    ioc = "-" if not iocs else (iocs[0] if len(iocs) == 1 and len(iocs[0]) <= 34 else iocs[0][:33] + "\u2026")
    return "src %s \u2192 dst %s \u00B7 host %s \u00B7 ioc %s" % (
        _short_list(_uniq(r["Source_IP"] for r in rows)), _short_list(_uniq(r["Destination_IP"] for r in rows)),
        _short_list(_uniq(_host_name(r["Affected_Host"]) for r in rows), 1, 22), ioc)


def _worst(counter) -> str:
    for s in SEV_ORDER:
        if counter[s]:
            return s
    return "-"


def _phase_stats(name: str) -> dict:
    cache = _CACHE.setdefault("phase_stats", {})
    if name not in cache:
        ph = PHASES[name]
        ids = sorted(set(i for s in ph["steps"] for i in s[2]))
        rows = _rows_by_id()
        sev = Counter(rows[i]["Severity"] for i in ids if i in rows)
        mins = []
        for i in ids:
            if i in rows:
                h, m = rows[i]["Event_Time"].split()[-1].split(":")
                mins.append(int(h) * 60 + int(m))
        window = "%02d:%02d-%02d:%02d" % (min(mins) // 60, min(mins) % 60, max(mins) // 60, max(mins) % 60) if mins else "--"
        cache[name] = {"ids": ids, "frames": _frames_of(ids), "sev": sev, "window": window}
    return cache[name]


def _mmss(seconds: float) -> str:
    return "%02d:%02d" % divmod(int(max(0, seconds)), 60)


def _spark(values: list, width: int = 22) -> str:
    values = values[-width:]
    if not values:
        return SPARK[0]
    top = max(values) or 1
    return "".join(SPARK[min(7, int(v / top * 7.99))] for v in values)


def _panel_lines(frac, idx, name, el, span, spin, width, live) -> list:
    pips = []
    names = width >= 96
    for i, (pname, _d, _w) in enumerate(LIFECYCLE, 1):
        label = PHASES[pname]["short"] if names else str(i)
        if i < idx:
            pips.append(paint("\u25C9 " + label, BRIGHT_CYAN))
        elif i == idx:
            pips.append(paint(("\u25CE " if int(el * 3) % 2 else "\u25C9 ") + label, BOLD, SKY_BLUE))
        else:
            pips.append(paint("\u25CB " + label, DARK_GRAY))
    l1 = "  " + "  ".join(pips)
    bw = max(14, min(44, width - 58))
    l2 = "  %s %s  %s" % (bar_text(frac, bw, tick=(el * 0.7) % 1.0), paint("%3d%%" % int(round(frac * 100)), BOLD, BRIGHT_CYAN),
                          paint("elapsed %s / %s   eta %s" % (_mmss(el), _mmss(span), _mmss(span - el)), DARK_GRAY))
    l3 = "  %s %s  %s %s  %s %s  %s %s %s" % (
        paint("events", SLATE_GRAY), paint("%3d/%d" % (int(EXPECTED_EVENTS * frac), EXPECTED_EVENTS), SKY_BLUE),
        paint("frames", SLATE_GRAY), paint("%3d/%d" % (int(EXPECTED_FRAMES * frac), EXPECTED_FRAMES), SKY_BLUE),
        paint("stage", SLATE_GRAY), paint("%d/%d %s" % (idx, len(LIFECYCLE), name), SKY_BLUE),
        paint("threat", SLATE_GRAY), paint(THREAT_LEVELS[idx - 1], BOLD, BRIGHT_CYAN),
        paint(SPARK[:idx], COOL_BLUE))
    sev = live["sev"]
    l4 = "  %s %s  %s %s" % (
        paint("alerts", SLATE_GRAY),
        paint(" \u00B7 ".join("%s %d" % (SEV_SHORT[s], sev[s]) for s in SEV_ORDER), SKY_BLUE),
        paint("heat", SLATE_GRAY), paint(_spark(live["heat"]), COOL_BLUE))
    row = live["row"]
    if row is not None:
        l5 = "  %s %s" % (paint("\u25B8 EID %s" % row["Event_ID"], BOLD, BRIGHT_CYAN),
                          paint("%s \u00B7 %s \u00B7 %s \u2192 %s \u00B7 %s" % (
                              row["Event_Time"].split()[-1], row["Severity"], row["Source_IP"], row["Destination_IP"],
                              row["Observed_Activity"]), MIST))
        ioc = row["IOC"]
    else:
        l5, ioc = "  " + paint("\u25B8 awaiting telemetry", DARK_GRAY), "-"
    msgs = MICRO_STATUS.get(name, ("",))
    slot = el / 0.9
    msg = msgs[int(slot) % len(msgs)]
    typed = msg[: int((slot % 1.0) * 40) + 1]
    l6 = "  %s %s   %s %s" % (paint(spin, BOLD, BRIGHT_CYAN), paint(typed, STEEL),
                             paint("ioc", SLATE_GRAY), paint(ioc, DARK_GRAY))
    return [l1, l2, l3, l4, l5, l6]


def lifecycle_progress(total_seconds: float = LIFECYCLE_SECONDS) -> None:
    out()
    out(paint("  ZERO-DAY EXPLOIT LIFECYCLE", BOLD, SKY_BLUE) + paint("  - simulating attack stages", DARK_GRAY))
    out()
    animate = is_tty()
    width = term_width()
    total_w = sum(p[2] for p in LIFECYCLE)
    start = time.monotonic()
    by_id = _rows_by_id()
    panel = {"up": False}
    live = {"sev": Counter(), "heat": [], "row": None, "last_sample": 0.0}

    def clear_panel() -> None:
        if panel["up"]:
            out("\033[%dA\r\033[J" % PANEL_LINES, end="")
            panel["up"] = False

    def emit(line: str) -> None:
        clear_panel()
        out(clip_ansi(line, width - 1))

    def run_until(deadline: float, idx: int, name: str, ids: list) -> None:
        began = time.monotonic()
        span = max(1e-6, deadline - began)
        while True:
            now = time.monotonic()
            if now >= deadline:
                return
            k = min(len(ids), int((now - began) / span * len(ids)))
            shown = Counter(live["sev"])
            for i in ids[:k]:
                if i in by_id:
                    shown[by_id[i]["Severity"]] += 1
            cur = ids[min(len(ids) - 1, k)]
            panel_live = {"sev": shown, "heat": live["heat"], "row": by_id.get(cur)}
            el = now - start
            if el - live["last_sample"] >= 0.25:
                live["heat"].append(sum(SEV_WEIGHT[s] * n for s, n in shown.items()))
                live["last_sample"] = el
            lines = _panel_lines(min(1.0, el / total_seconds), idx, name, el, total_seconds,
                                 SPINNER[int(el * 14) % len(SPINNER)], width, panel_live)
            if panel["up"]:
                out("\033[%dA" % PANEL_LINES, end="")
            for line in lines:
                out("\r\033[2K" + clip_ansi(line, width - 1))
            panel["up"] = True
            time.sleep(min(0.05, max(0.0, deadline - now)))

    cum = 0.0
    for idx, (name, detail, weight) in enumerate(LIFECYCLE, 1):
        ph, st = PHASES[name], _phase_stats(name)
        p_start = start + total_seconds * cum / total_w
        cum += weight
        p_end = start + total_seconds * cum / total_w
        sev = " \u00B7 ".join("%s %d" % (SEV_SHORT[s], st["sev"][s]) for s in SEV_ORDER if st["sev"][s])
        emit(" %s %s %s  %s" % (paint("\u25B8", BOLD, BRIGHT_CYAN), paint("[%d/%d]" % (idx, len(LIFECYCLE)), DARK_GRAY),
                                paint(name, BOLD, SKY_BLUE), paint(ph["tactic"], SLATE_GRAY)))
        emit("      " + paint("kill chain %s \u00B7 events %d \u00B7 %s \u00B7 window %s \u00B7 %s" % (
            ph["kc"], len(st["ids"]), _fmt_frames(st["frames"]), st["window"], sev), DARK_GRAY))
        steps = ph["steps"]
        for si, (tech, text, ids) in enumerate(steps, 1):
            if animate:
                run_until(p_start + (p_end - p_start) * si / len(steps), idx, name, ids)
            for i in ids:
                if i in by_id:
                    live["sev"][by_id[i]["Severity"]] += 1
            last = si == len(steps) and not ph["decoys"]
            emit("    %s %s %s %s %s %s" % (
                paint("\u2570\u2500" if last else "\u251C\u2500", SLATE_GRAY), paint("\u2713", BOLD, BRIGHT_CYAN),
                paint("%-9s" % tech, BOLD, SKY_BLUE), paint("%-58s" % text, MIST),
                paint("EID %-8s" % _fmt_ids(ids), SLATE_GRAY), paint(_fmt_frames(_frames_of(ids)), DARK_GRAY)))
            emit("    %s%s" % (paint("  " if last else "\u2502 ", SLATE_GRAY) + "       ", paint(_step_meta(ids), DARK_GRAY)))
        if ph["decoys"]:
            emit("    %s %s %s" % (paint("\u2570\u2500", SLATE_GRAY), paint("\u25CC", SLATE_GRAY),
                                   paint("false-positive guard: %d approved/benign event%s filtered (EID %s)" % (
                                       len(ph["decoys"]), "" if len(ph["decoys"]) == 1 else "s", _fmt_ids(ph["decoys"])), SLATE_GRAY)))
        spl, ws = ph["hunt"]
        emit("    %s %s %s %s" % (paint("\u27F6", BOLD, COOL_BLUE), paint("hunt", BOLD, SLATE_GRAY),
                                 paint("SPL " + " ".join(spl), SKY_BLUE), paint("\u00B7 Wireshark " + " ".join(ws), SKY_BLUE)))
        emit("%s %s %s" % (ok_tag(), paint("%-21s" % name, BOLD, SKY_BLUE), paint(detail, SLATE_GRAY)))
    clear_panel()
    draw_bar(1.0, "lifecycle complete")
    out()
    out()
    _lifecycle_summary(width)


def _lifecycle_summary(width: int) -> None:
    rows = rows_as_dicts()
    by_id = _rows_by_id()
    mapped, guarded, techniques = set(), set(), set()
    for ph in PHASES.values():
        guarded.update(ph["decoys"])
        for tech, _text, ids in ph["steps"]:
            mapped.update(ids)
            techniques.add(tech)
    sev = Counter(r["Severity"] for r in rows)
    guard_sev = Counter(by_id[i]["Severity"] for i in guarded if i in by_id)
    background = len(rows) - len(mapped) - len(guarded)
    rule = paint("\u2500" * max(8, min(width, 100) - 28), DARK_GRAY)

    def line(label: str, value: str) -> None:
        out(clip_ansi("  %s %s" % (paint("%-16s" % label, SLATE_GRAY), value), width - 1))

    out("  " + paint("LIFECYCLE SUMMARY", BOLD, SKY_BLUE) + " " + rule)
    line("stages", paint("%d attack stages, %d distinct MITRE ATT&CK technique IDs" % (len(LIFECYCLE), len(techniques)), MIST))
    line("events mapped", paint("%d of %d  \u00B7  %d of %d frames" % (len(mapped), len(rows), len(_frames_of(mapped)), EXPECTED_FRAMES), MIST))
    line("fp guarded", paint("%d approved/benign events (%s)" % (
        len(guarded), ", ".join("%s %d" % (SEV_SHORT[s], guard_sev[s]) for s in SEV_ORDER if guard_sev[s])), MIST))
    line("background", paint("%d events of normal enterprise traffic" % background, MIST))
    line("severity", paint("  \u00B7  ".join("%s %d" % (s, sev[s]) for s in SEV_ORDER if sev[s]), SKY_BLUE))
    ext = Counter()
    hosts = Counter()
    for i in mapped:
        r = by_id.get(i)
        if not r:
            continue
        if _IPV4.match(r["Source_IP"]) and not _private(r["Source_IP"]):
            ext[r["Source_IP"]] += 1
        if r["Affected_Host"] not in ("N/A", ""):
            hosts[_host_name(r["Affected_Host"])] += 1
    line("top sources", paint("  \u00B7  ".join("%s (%d)" % kv for kv in ext.most_common(3)), SKY_BLUE))
    line("top hosts", paint("  \u00B7  ".join("%s (%d)" % ((h if len(h) <= 24 else h[:23] + "\u2026"), n) for h, n in hosts.most_common(3)), SKY_BLUE))
    out()
    out("  " + paint("STAGE MATRIX", BOLD, SKY_BLUE) + " " + rule)
    out(clip_ansi("  " + paint("%-2s %-21s %6s %6s  %-11s %-13s %s" % ("#", "stage", "events", "frames", "window", "worst", "hunt"), BOLD, STEEL), width - 1))
    for idx, (name, _d, _w) in enumerate(LIFECYCLE, 1):
        st, ph = _phase_stats(name), PHASES[name]
        spl, ws = ph["hunt"]
        out(clip_ansi("  " + paint("%-2d %-21s %6d %6d  %-11s %-13s %s" % (
            idx, name, len(st["ids"]), len(st["frames"]), st["window"], _worst(st["sev"]),
            " ".join(spl) + " | " + " ".join(ws)), MIST), width - 1))
    out()


def forge_progress(total_seconds: float = 3.2) -> None:
    frames = load_frames()
    n = len(frames)
    animate = is_tty()
    out()
    out(paint("  FORGING RAW PACKET STREAM", BOLD, SKY_BLUE) + paint("  - serializing %d frames to pcapng" % n, DARK_GRAY))
    out()
    steps = 40
    if animate:
        for s in range(steps + 1):
            done = int(n * s / steps)
            draw_bar(s / steps, "frame %d/%d" % (done, n))
            nap(total_seconds / steps)
    else:
        draw_bar(1.0, "frame %d/%d" % (n, n))
    out()
    out()


# --------------------------------------------------------------------------- #
#  Packet dissection (lightweight, display only)
# --------------------------------------------------------------------------- #
def _mac(b: bytes) -> str:
    return ":".join("%02x" % x for x in b)


def _ip(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def _dns_name(data: bytes, pos: int):
    labels, jumped, end, guard = [], False, None, 0
    while guard < 64:
        guard += 1
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            jumped, pos = True, ptr
            continue
        labels.append(data[pos + 1:pos + 1 + ln].decode("latin1"))
        pos += 1 + ln
    return ".".join(labels), (end if jumped else pos)


def parse_dns(data: bytes):
    try:
        tid, flags, qd, an = struct.unpack(">HHHH", data[:8])
        name, pos = _dns_name(data, 12)
        qtype = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 4
        answers = []
        for _ in range(an):
            _, pos = _dns_name(data, pos)
            atype, _cls, _ttl, rlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if atype == 1 and rlen == 4:
                answers.append(_ip(data[pos:pos + 4]))
            pos += rlen
        return {"id": tid, "resp": bool(flags & 0x8000), "name": name, "qtype": qtype, "answers": answers}
    except Exception:
        return None


def parse_frame(raw: bytes) -> dict:
    pf = {"raw": raw, "len": len(raw), "kind": "other"}
    if len(raw) < 14:
        return pf
    pf["eth_dst"], pf["eth_src"] = _mac(raw[0:6]), _mac(raw[6:12])
    etype = struct.unpack(">H", raw[12:14])[0]
    if etype == 0x0806 and len(raw) >= 42:
        op = struct.unpack(">H", raw[20:22])[0]
        pf.update(kind="arp", op=op, sha=_mac(raw[22:28]), spa=_ip(raw[28:32]), tha=_mac(raw[32:38]), tpa=_ip(raw[38:42]))
        return pf
    if etype != 0x0800 or len(raw) < 34:
        return pf
    ihl = (raw[14] & 0x0F) * 4
    total = struct.unpack(">H", raw[16:18])[0]
    proto = raw[23]
    pf.update(kind="ip", ttl=raw[22], ip_proto=proto, src=_ip(raw[26:30]), dst=_ip(raw[30:34]))
    l4 = raw[14 + ihl:14 + max(ihl, min(total, len(raw) - 14))]
    pf["ip_len"] = total
    if proto == 6 and len(l4) >= 20:
        sp, dp, seq, ack = struct.unpack(">HHII", l4[:12])
        off = (l4[12] >> 4) * 4
        flags = l4[13]
        win = struct.unpack(">H", l4[14:16])[0]
        pf.update(kind="tcp", sport=sp, dport=dp, seq=seq, ack=ack, flags=flags, win=win, payload=l4[off:])
    elif proto == 17 and len(l4) >= 8:
        sp, dp = struct.unpack(">HH", l4[:4])
        pf.update(kind="udp", sport=sp, dport=dp, payload=l4[8:])
        if 53 in (sp, dp):
            pf["dns"] = parse_dns(l4[8:])
    elif proto == 1 and len(l4) >= 8:
        itype, icode = l4[0], l4[1]
        ident, seqn = struct.unpack(">HH", l4[4:8])
        pf.update(kind="icmp", icmp_type=itype, icmp_code=icode, icmp_id=ident, icmp_seq=seqn, icmp_len=len(l4))
    elif proto == 2:
        pf.update(kind="igmp", igmp_type=l4[0] if l4 else 0)
    return pf


def parsed_frames() -> list:
    if "parsed" not in _CACHE:
        _CACHE["parsed"] = [parse_frame(f.raw) for f in load_frames()]
    return _CACHE["parsed"]


_TCP_FLAG_ORDER = (("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08), ("ACK", 0x10), ("URG", 0x20))
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"HEAD ", b"OPTIONS ", b"TRACE ", b"QUERY ", b"DELETE ", b"CONNECT ")
_SMTP_VERBS = ("EHLO", "HELO", "MAIL", "RCPT", "DATA", "QUIT", "AUTH", "RSET", "NOOP", "STARTTLS")
_FTP_VERBS = ("USER", "PASS", "TYPE", "LIST", "RETR", "QUIT", "PORT", "PASV", "CWD", "SYST", "STOR", "PWD")
_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}


def _flag_names(flags: int) -> str:
    return ", ".join(n for n, bit in _TCP_FLAG_ORDER if flags & bit)


def _tcpdump_flags(flags: int) -> str:
    s = ""
    for ch, bit in (("F", 0x01), ("S", 0x02), ("R", 0x04), ("P", 0x08)):
        if flags & bit:
            s += ch
    if flags & 0x10:
        s += "."
    return s or "none"


def _first_line(payload: bytes, limit: int = 90) -> str:
    if payload and sum(1 for b in payload[:64] if b < 32 or b > 126) > len(payload[:64]) // 4:
        return "[opaque/encrypted payload, %d bytes]" % len(payload)
    text = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0].decode("latin1", "replace")
    text = "".join(c if 32 <= ord(c) < 127 else "." for c in text)
    return text[:limit]


def summarize(pf: dict, state: dict) -> dict:
    """Return {'proto','src','dst','info','dump'} for one frame (tshark-like + tcpdump-like)."""
    kind = pf["kind"]
    if kind == "arp":
        if pf["op"] == 2 and pf["spa"] == pf["tpa"]:
            info = "Gratuitous ARP for %s (Reply)" % pf["spa"]
            dump = "ARP, Reply %s is-at %s, length 28" % (pf["spa"], pf["sha"])
        elif pf["op"] == 2:
            info = "%s is at %s" % (pf["spa"], pf["sha"])
            dump = "ARP, Reply %s is-at %s, length 28" % (pf["spa"], pf["sha"])
        else:
            info = "Who has %s? Tell %s" % (pf["tpa"], pf["spa"])
            dump = "ARP, Request who-has %s tell %s, length 28" % (pf["tpa"], pf["spa"])
        return {"proto": "ARP", "src": pf["eth_src"], "dst": pf["eth_dst"], "info": info, "dump": dump}
    if kind == "other" or "src" not in pf:
        return {"proto": "ETH", "src": pf.get("eth_src", "?"), "dst": pf.get("eth_dst", "?"),
                "info": "Ethernet frame, %d bytes" % pf["len"], "dump": "ethernet, length %d" % pf["len"]}

    src, dst = pf["src"], pf["dst"]
    base = {"src": src, "dst": dst}
    if kind == "icmp":
        t = pf["icmp_type"]
        label = {8: "Echo (ping) request", 0: "Echo (ping) reply"}.get(t, "ICMP type %d" % t)
        seq_le = ((pf["icmp_seq"] & 0xFF) << 8) | (pf["icmp_seq"] >> 8)
        base.update(proto="ICMP",
                    info="%s  id=0x%04x, seq=%d/%d, ttl=%d" % (label, pf["icmp_id"], pf["icmp_seq"], seq_le, pf["ttl"]),
                    dump="ICMP %s, id %d, seq %d, length %d" % (
                        "echo request" if t == 8 else "echo reply" if t == 0 else "type %d" % t,
                        pf["icmp_id"], pf["icmp_seq"], pf["icmp_len"]))
        return base
    if kind == "igmp":
        base.update(proto="IGMPv3", info="Membership Report", dump="igmp v3 report")
        return base
    if kind == "udp":
        sp, dp, payload = pf["sport"], pf["dport"], pf["payload"]
        ports = (sp, dp)
        dump_udp = "UDP, length %d" % len(payload)
        dns = pf.get("dns")
        if 53 in ports and dns:
            qt = _QTYPES.get(dns["qtype"], str(dns["qtype"]))
            if dns["resp"]:
                ans = ", ".join(dns["answers"]) if dns["answers"] else "no answer"
                base.update(proto="DNS", info="Standard query response 0x%04x %s %s %s" % (dns["id"], qt, dns["name"], ans),
                            dump="%d %d/0/0 %s %s (%d)" % (dns["id"], len(dns["answers"]), qt, ans, len(payload)))
            else:
                base.update(proto="DNS", info="Standard query 0x%04x %s %s" % (dns["id"], qt, dns["name"]),
                            dump="%d+ %s? %s. (%d)" % (dns["id"], qt, dns["name"], len(payload)))
        elif 67 in ports or 68 in ports:
            base.update(proto="DHCP", info=_first_line(payload, 70), dump="BOOTP/DHCP, length %d" % len(payload))
        elif 443 in ports and payload and payload[0] & 0x80:
            ptype = (payload[0] >> 4) & 0x03
            name = ("Initial", "0-RTT", "Handshake", "Retry")[ptype]
            base.update(proto="QUIC", info="%s, long header, Len=%d" % (name, len(payload)), dump="UDP, length %d" % len(payload))
        elif 514 in ports:
            base.update(proto="SYSLOG", info=_first_line(payload, 100), dump="SYSLOG, length %d" % len(payload))
        elif 2055 in ports:
            base.update(proto="CFLOW", info="Telemetry record, %d bytes" % len(payload), dump="NetFlow/telemetry, length %d" % len(payload))
        else:
            base.update(proto="UDP", info="%d \u2192 %d Len=%d" % (sp, dp, len(payload)), dump=dump_udp)
        base["dump_ports"] = (sp, dp)
        return base

    # ---- TCP ---------------------------------------------------------------
    sp, dp, flags, payload = pf["sport"], pf["dport"], pf["flags"], pf["payload"]
    key, rkey = (src, sp, dst, dp), (dst, dp, src, sp)
    base_seq = state.setdefault(key, pf["seq"])
    rel_seq = (pf["seq"] - base_seq) & 0xFFFFFFFF
    rel_ack = None
    if flags & 0x10:
        rbase = state.get(rkey)
        rel_ack = ((pf["ack"] - rbase) & 0xFFFFFFFF) if rbase is not None else pf["ack"]
    plen = len(payload)
    tail = "Seq=%d %sWin=%d Len=%d" % (rel_seq, ("Ack=%d " % rel_ack) if rel_ack is not None else "", pf["win"], plen)
    generic = "%d \u2192 %d [%s] %s" % (sp, dp, _flag_names(flags), tail)
    dump = "Flags [%s], seq %d%s, %swin %d, length %d" % (
        _tcpdump_flags(flags),
        rel_seq, (":%d" % (rel_seq + plen)) if plen else "",
        ("ack %d, " % rel_ack) if rel_ack is not None else "", pf["win"], plen)
    base.update(proto="TCP", info=generic, dump=dump, dump_ports=(sp, dp))

    if plen:
        ports = (sp, dp)
        first = payload[:8]
        if (80 in ports or 8080 in ports) and (payload.startswith(_HTTP_METHODS) or payload.startswith(b"HTTP/")):
            base.update(proto="HTTP", info=_first_line(payload, 90))
        elif 443 in ports and payload[0] in (0x14, 0x15, 0x16, 0x17) and plen > 5 and payload[1] == 3:
            rec = payload[0]
            if rec == 0x16:
                hs = payload[5] if plen > 5 else 0
                label = {1: "Client Hello", 2: "Server Hello"}.get(hs, "Handshake")
            else:
                label = {0x14: "Change Cipher Spec", 0x15: "Encrypted Alert", 0x17: "Application Data"}[rec]
            base.update(proto="TLS", info=label)
        elif 25 in ports:
            word = payload.split(b" ", 1)[0].split(b"\r", 1)[0].decode("latin1").upper()
            if word in _SMTP_VERBS:
                base.update(proto="SMTP", info="C: %s ..." % word)
            elif payload[:3].isdigit():
                base.update(proto="SMTP", info="S: %s" % payload[:3].decode())
        elif 21 in ports:
            word = payload.split(b" ", 1)[0].split(b"\r", 1)[0].decode("latin1").upper()
            if word in _FTP_VERBS:
                base.update(proto="FTP", info="Request: %s ..." % word)
            elif payload[:3].isdigit():
                base.update(proto="FTP", info="Response: %s" % payload[:3].decode())
        elif 22 in ports and first.startswith(b"SSH-"):
            base.update(proto="SSHv2", info="Protocol (%s)" % _first_line(payload, 60))
    return base


# --------------------------------------------------------------------------- #
#  Live capture replay
# --------------------------------------------------------------------------- #
PROTO_COLORS = {
    "TCP": 110, "HTTP": 51, "TLS": 81, "DNS": 159, "DHCP": 117, "QUIC": 117, "ICMP": 69, "IGMPv3": 69,
    "ARP": 75, "SMTP": 75, "FTP": 75, "SSHv2": 75, "SYSLOG": 245, "CFLOW": 245, "UDP": 110, "ETH": 245,
}


def _event_tag(comment: bytes) -> str:
    text = comment.decode("latin1", "replace")
    m = re.match(r"\[Event_ID=(\d+)", text)
    if m:
        return m.group(1)
    if text.startswith("[CTF-DRILL"):
        return "CTF"
    return "-"


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - 1)] + "\u2026"


GHOST_STAGES = ((0.0, 240), (0.45, 66), (0.8, 110))      # (revealed share, color)
GHOST_STEP = 0.055
GHOST_TOTAL = GHOST_STEP * len(GHOST_STAGES)


def _ghost_mix(text: str, share: float, rng: random.Random) -> str:
    return "".join(c if c == " " or rng.random() < share else rng.choice("\u2591\u2592\u2593\u00B7") for c in text)


def ghost_append(text: str, color: str, bold: str, rng: random.Random) -> None:
    """Materialize a line out of dim noise: shade glyphs -> half revealed -> final colored text."""
    for share, shade in GHOST_STAGES:
        out("\r\033[2K" + paint(_ghost_mix(text, share, rng), _fg(shade)), end="")
        time.sleep(GHOST_STEP)
    out("\r\033[2K" + paint(text, color, bold))


def _wait_until(deadline: float) -> None:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.25))


def replay_capture(session: Session, style: str = "tshark", duration=None) -> None:
    """Replay the 735 frames. duration=None keeps the original quick pacing; a number of seconds
    stretches the capture over that window with the ghost-append effect (tty only)."""
    frames = load_frames()
    parsed = parsed_frames()
    width = term_width()
    show_ev = width >= 118
    t0 = frames[0].ts_us
    state: dict = {}
    count = 0
    ghost = duration is not None and is_tty()
    instant = duration is not None and not ghost
    out()
    out(paint("  \u25B6 LIVE CAPTURE", BOLD, BRIGHT_CYAN) + paint("  replaying %s on eth0 (Ctrl+C to stop)" % PCAP_NAME, SLATE_GRAY))
    out()
    if ghost:
        load_step("Opening interface eth0", 0.8, "device eth0 entered promiscuous mode")
        load_step("Arming replay engine", 0.8, "%d frames over %02d:%02d, ghost-append renderer" % (len(frames), duration // 60, duration % 60))
        out()
    if style == "tcpdump":
        out(paint("tcpdump: listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes", MIST))
    else:
        out(paint("Capturing on 'eth0'", MIST))
        head = "%4s %9s %-15s %-15s %-7s %5s %s%s" % (
            "No.", "Time", "Source", "Destination", "Proto", "Len", "EV   " if show_ev else "", "Info")
        out(paint(_clip(head, width - 1), BOLD, STEEL))
    prev_ts = frames[0].ts_us
    cum_weights, acc = [], 0.0
    for i, fr in enumerate(frames):
        gap = 0.0 if i == 0 else max(0.0, (fr.ts_us - frames[i - 1].ts_us) / 1e6)
        acc += 0.35 + min(gap, 3.0)
        cum_weights.append(acc)
    started = time.monotonic()
    try:
        for i, (fr, pf) in enumerate(zip(frames, parsed)):
            gap = max(0.0, (fr.ts_us - prev_ts) / 1e6)
            prev_ts = fr.ts_us
            if duration is None:
                nap(min(gap, 1.0) * 0.14 + 0.004)
            sm = summarize(pf, state)
            color = _fg(PROTO_COLORS.get(sm["proto"], 110)) if USE_COLOR else ""
            if style == "tcpdump":
                stamp = dt.datetime.fromtimestamp(fr.ts_us // 1000000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                stamp += ".%06d" % (fr.ts_us % 1000000)
                if pf["kind"] == "arp":
                    line = "%s %s" % (stamp, sm["dump"])
                elif pf["kind"] in ("tcp", "udp"):
                    sp, dp = sm["dump_ports"]
                    if pf["kind"] == "udp" and sm["proto"] in ("UDP", "QUIC", "SYSLOG", "CFLOW", "DHCP"):
                        rest = "UDP, length %d" % len(pf["payload"])
                    else:
                        rest = sm["dump"]
                    line = "%s IP %s.%d > %s.%d: %s" % (stamp, sm["src"], sp, sm["dst"], dp, rest)
                else:
                    line = "%s IP %s > %s: %s" % (stamp, sm["src"], sm["dst"], sm["dump"])
            else:
                rel = "%d.%06d" % divmod(fr.ts_us - t0, 1000000)
                ev = ("%-4s " % _event_tag(fr.comment)) if show_ev else ""
                line = "%4d %9s %-15s %-15s %-7s %5d %s%s" % (fr.no, rel, sm["src"], sm["dst"], sm["proto"], pf["len"], ev, sm["info"])
            text = _clip(line, width - 1)
            bold = BOLD if sm["proto"] in ("HTTP",) else ""
            if ghost:
                _wait_until(started + duration * cum_weights[i] / cum_weights[-1] - GHOST_TOTAL)
                ghost_append(text, color, bold, random.Random(fr.no))
            else:
                out(paint(text, color, bold))
            count += 1
    except KeyboardInterrupt:
        out("\r\033[2K^C" if ghost else "^C")
    session.last_capture_frames = count
    elapsed = time.monotonic() - started
    out()
    if style == "tcpdump":
        out(paint("%d packets captured" % count, MIST))
        out(paint("%d packets received by filter" % count, MIST))
        out(paint("0 packets dropped by kernel", MIST))
    else:
        out(paint("%d packets captured" % count, MIST))
    if ghost:
        out(paint("replay window %02d:%02d" % (elapsed // 60, elapsed % 60), DARK_GRAY))
    out()


# --------------------------------------------------------------------------- #
#  Commands: --run / --rawpacket / --clean / status
# --------------------------------------------------------------------------- #
def cmd_run(session: Session, fast: bool = False) -> None:
    global FAST
    previous = FAST
    if fast:
        FAST = True                      # skips every animation delay for this command only
    try:
        _run_simulation(session)
    finally:
        FAST = previous


def _run_simulation(session: Session) -> None:
    try:
        out()
        info_line("Workspace root: %s" % session.root)
        if not scaffold(session):
            return
        lifecycle_progress()
        write_dataset(session)
        write_packets(session)
        session.runs += 1
        session.last_run = dt.datetime.now()
        session.last_error = None
        out()
        out("  " + paint("DATASET  ", BOLD, SKY_BLUE) + paint(session.csv_path, MIST))
        out("  " + paint("CAPTURE  ", BOLD, SKY_BLUE) + paint(session.pcap_path, MIST))
        out("  " + paint("INGEST   ", BOLD, SKY_BLUE) + paint("Splunk > Add Data > Upload > %s (index=main, sourcetype=csv)" % CSV_NAME, MIST))
        out("  " + paint("ANALYZE  ", BOLD, SKY_BLUE) + paint("Wireshark > File > Open > %s" % PCAP_NAME, MIST))
        nap(1.2)
        replay_capture(session, duration=REPLAY_SECONDS)
        out(paint("  Next: sudo ./threat-sim --queries   |   sudo ./threat-sim --filters", SLATE_GRAY))
    except (DataIntegrityError, OSError) as exc:
        session.last_error = str(exc)
        fail_line("Simulation aborted: %s" % exc)


def cmd_rawpacket(session: Session, style: str = "tshark") -> None:
    try:
        out()
        info_line("Workspace root: %s" % session.root)
        if not scaffold(session):
            return
        forge_progress()
        write_packets(session)
        session.last_error = None
        nap(0.8)
        replay_capture(session, style)
    except (DataIntegrityError, OSError) as exc:
        session.last_error = str(exc)
        fail_line("Packet forge aborted: %s" % exc)


def cmd_clean(session: Session, assume_yes: bool = False) -> None:
    targets = [session.csv_path, session.pcap_path]
    present = [p for p in targets if os.path.isfile(p)]
    out()
    if not present:
        info_line("Nothing to purge - no generated artifacts under %s" % session.root)
        _clean_dirs(session)
        session.runs, session.last_run, session.last_capture_frames, session.last_error = 0, None, 0, None
        return
    out("  " + paint("Artifacts to purge:", BOLD, SKY_BLUE))
    for p in present:
        out("    " + paint(p, MIST))
    if not assume_yes:
        try:
            answer = input(paint("  Purge these files and reset the environment? [y/N] ", SKY_BLUE)).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
            out()
        if answer not in ("y", "yes"):
            info_line("Clean cancelled - nothing was deleted.")
            return
    for p in present:
        try:
            os.remove(p)
            ok_line("Removed %s" % p)
        except OSError as exc:
            fail_line("Could not remove %s: %s" % (p, exc))
    _clean_dirs(session)
    session.runs, session.last_run, session.last_capture_frames, session.last_error = 0, None, 0, None
    ok_line("Environment reset")


def _clean_dirs(session: Session) -> None:
    for d in (session.dataset_dir, session.packet_dir, session.root):
        try:
            if os.path.isdir(d) and not os.listdir(d):
                os.rmdir(d)
                ok_line("Removed empty directory %s" % d)
        except OSError:
            pass


def cmd_status(session: Session) -> None:
    csv_i = inspect_csv(session.csv_path)
    pcap_i = inspect_pcapng(session.pcap_path)

    def mark(good: bool, warn: bool = False) -> str:
        return ok_tag() if good else (paint("[ -- ]", SLATE_GRAY) if warn else fail_tag())

    def row(label: str, value: str) -> None:
        out("  %s %s" % (paint("%-17s" % label, SLATE_GRAY), value))

    out()
    out("  " + paint("BLACKICE THREAT LAB", BOLD, BRIGHT_CYAN) + paint("  - ZERO DAY EXPLOIT  /  status", SKY_BLUE))
    out("  " + paint("\u2500" * 60, DARK_GRAY))
    row("Platform", paint("%s %s / Python %s" % (platform.system(), platform.release(), platform.python_version()), MIST))
    row("Workspace root", paint(session.root, MIST))
    try:
        embedded_ok = len(load_rows()) - 1 == EXPECTED_EVENTS and len(load_frames()) == EXPECTED_FRAMES
        build_csv_bytes()
        build_pcapng_bytes()
    except DataIntegrityError:
        embedded_ok = False
    row("Embedded engine", "%s %s" % (mark(embedded_ok), paint("%d events / %d frames, SHA-256 verified" % (EXPECTED_EVENTS, EXPECTED_FRAMES), MIST)))
    if csv_i["exists"]:
        good = csv_i["sha_ok"] and csv_i["records"] == EXPECTED_EVENTS
        txt = "%s  %s events  %s  %s" % (CSV_NAME, csv_i["records"], human_size(csv_i["size"]),
                                         "sha256 OK" if csv_i["sha_ok"] else "MODIFIED (digest differs)")
        row("attack_dataset/", "%s %s" % (mark(good), paint(txt, MIST)))
    else:
        row("attack_dataset/", "%s %s" % (mark(False, True), paint("not generated - run: sudo ./threat-sim --run", DARK_GRAY)))
    if pcap_i["exists"]:
        good = pcap_i["sha_ok"] and pcap_i["frames"] == EXPECTED_FRAMES
        txt = "%s  %s frames  %s  %s" % (PCAP_NAME, pcap_i["frames"], human_size(pcap_i["size"]),
                                         "sha256 OK" if pcap_i["sha_ok"] else "MODIFIED (digest differs)")
        row("raw_packet/", "%s %s" % (mark(good), paint(txt, MIST)))
    else:
        row("raw_packet/", "%s %s" % (mark(False, True), paint("not generated - run: sudo ./threat-sim --run", DARK_GRAY)))
    row("Simulation runs", paint(str(session.runs) + (" (last: %s)" % session.last_run.strftime("%H:%M:%S") if session.last_run else ""), MIST))
    row("Last capture", paint("%d frames replayed" % session.last_capture_frames if session.last_capture_frames else "none this session", MIST))
    row("Last error", paint(session.last_error or "none", MIST))
    both = csv_i["exists"] and pcap_i["exists"]
    healthy = embedded_ok and both and csv_i["sha_ok"] and pcap_i["sha_ok"]
    if healthy:
        state = paint("READY - SIEM and capture artifacts present and verified", BOLD, BRIGHT_CYAN)
    elif embedded_ok and not both:
        state = paint("STANDBY - engine healthy, artifacts not (fully) generated", BOLD, SKY_BLUE)
    else:
        state = paint("ATTENTION - integrity check failed, re-run --run to rebuild", BOLD, ICE_WHITE)
    out("  " + paint("\u2500" * 60, DARK_GRAY))
    row("Overall", state)
    out()


# --------------------------------------------------------------------------- #
#  Query libraries (SPL + Wireshark) with live "expected" figures
# --------------------------------------------------------------------------- #
SPL_BASE = 'index=main source="*zero_day_attack_dataset_splunk.csv"'
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _wc(pattern: str, text: str) -> bool:
    return fnmatch.fnmatchcase(text.lower(), pattern.lower())


def _anywc(patterns, text: str) -> bool:
    return any(_wc(p, text) for p in patterns)


def _private(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.")


def _n(rows: list, pred) -> int:
    return sum(1 for r in rows if pred(r))


SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def _e_severity(R):
    c = Counter(r["Severity"] for r in R)
    return ", ".join("%s=%d" % (s, c[s]) for s in SEV_ORDER if c[s])


def _e_external(R):
    c = Counter(r["Source_IP"] for r in R if _IPV4.match(r["Source_IP"]) and not _private(r["Source_IP"]))
    top = c.most_common(3)
    return "%d external source IPs; top: %s" % (len(c), ", ".join("%s (%d)" % kv for kv in top))


def _c2_rows(R):
    t = "203.0.113.199"
    return [r for r in R if r["Destination_IP"] == t or r["Source_IP"] == t or t in r["IOC"] or t in r["Evidence"]]


def _e_c2(R):
    rows = _c2_rows(R)
    ports = sorted(set(m.group(1) for r in rows for m in [re.search(r"203\.0\.113\.199:(\d+)", r["IOC"])] if m))
    return "%d rows; C2 ports seen in IOC: %s" % (len(rows), ", ".join(ports))


def _e_outbound(R):
    pairs = Counter((r["Source_IP"], r["Destination_IP"]) for r in R
                    if r["Source_IP"].startswith("10.") and _IPV4.match(r["Destination_IP"])
                    and not re.match(r"^(10\.|192\.168\.|224\.)", r["Destination_IP"]))
    return "%d internal->external source/destination pairs (%d rows)" % (len(pairs), sum(pairs.values()))


_PROC_SRC = ("edr-agent", "app-server", "db-prod")
_PROC_PAT = ("*Mimikatz*", "*sudo find*", "*shell*", "*insmod*", "*Anti-forensics*", "*sysrq*")
_LAT_PAT = ("Lateral movement*", "Password spraying*", "Internal phishing blast*")
_EXF_PAT = ("Data staging*", "Data exfiltration*", "Exfiltration channel*")
_TOOL_PAT = ("*mimikatz*", "*gh0st_rootkit*", "*update.exe*", "*.ghostpulse_locked*", "*db_dump_confidential*")
_IMPACT_PAT = ("Web defacement*", "Anti-forensics*", "Production database dropped*", "Ransomware impact*",
               "Kernel critical fault*", "Destructive payload*", "Kernel panic*")


def _e_exfil(R):
    rows = [r for r in R if _anywc(_EXF_PAT, r["Observed_Activity"])]
    big = [m.group(1) for r in rows for m in [re.search(r"BytesSent=(\d+)", r["Evidence"])] if m]
    mb = ", ".join("%s bytes = %.1f MB" % (b, int(b) / 1024.0 / 1024.0) for b in big)
    return "%d rows; %s" % (len(rows), mb)


def _e_ssh(R):
    fail = _n(R, lambda r: _wc("SSH brute force*", r["Observed_Activity"]))
    succ = _n(R, lambda r: _wc("SSH login accepted*", r["Observed_Activity"]))
    return "1 row: failures=%d successes=%d (203.0.113.77 -> svc_dbadmin)" % (fail, succ)


def _e_eclipse(R):
    return "%d rows" % _n(R, lambda r: any(_wc("*Eclipse*", r[k]) for k in ("Observed_Activity", "IOC", "Evidence", "Raw_Log")))


def _e_webedge(R):
    rows = [r for r in R if r["Log_Source"] == "web-edge-01"]
    c = Counter(r["Source_IP"] for r in rows)
    return "%d rows; " % len(rows) + ", ".join("%s (%d)" % kv for kv in c.most_common(3))


_METHOD_RE = re.compile(r"\b(PUT|PATCH|HEAD|OPTIONS|TRACE|QUERY)\b")


def _e_methods(R):
    return "%d rows" % _n(R, lambda r: r["Source_IP"] == "203.0.113.50" and _METHOD_RE.search(r["Observed_Activity"]))


_DOMAIN_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def _e_dns(R):
    doms = Counter()
    for r in R:
        if r["Log_Source"] == "dns-01":
            m = _DOMAIN_RE.search(r["Observed_Activity"])
            doms[m.group(0) if m else "(none)"] += 1
    return "%d rows across %d domains: %s" % (sum(doms.values()), len(doms), ", ".join(sorted(doms)))


def _e_pivot(R):
    groups = OrderedDict()
    for r in R:
        if r["Severity"] in ("Critical", "High", "Medium") and r["Source_IP"] != "N/A":
            groups.setdefault(r["Source_IP"], []).append(r)
    rows = [(ip, len(v), len(set(x["Affected_Host"] for x in v))) for ip, v in groups.items()
            if len(set(x["Affected_Host"] for x in v)) > 1]
    rows.sort(key=lambda t: -t[1])
    return "%d source IPs touch >1 host; top: %s" % (len(rows), ", ".join("%s (%d events, %d hosts)" % t for t in rows[:3]))


_SCORE = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1}


def _e_risk(R):
    risk = Counter()
    for r in R:
        risk[r["Affected_Host"]] += _SCORE.get(r["Severity"], 0)
    top = sorted(risk.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return "top hosts by risk: " + ", ".join("%s (%d)" % kv for kv in top)


def _e_fp(R):
    return "%d approved/authorized-activity rows (Severity=%s)" % (
        _n(R, lambda r: any(t in r["IOC"] for t in ("Ticket=", "ScanJob=", "Monitor="))),
        "/".join(sorted(set(r["Severity"] for r in R if any(t in r["IOC"] for t in ("Ticket=", "ScanJob=", "Monitor="))))))


SPL_LIBRARY = [
    ("A", "TRIAGE & RAW LOG", [
        ("Q01", "Raw log first - the whole dataset", "Every event with Raw_Log as the first column, in Event_ID order.", "",
         SPL_BASE + "\n| table Raw_Log Event_ID Event_Time Log_Source Affected_Host Affected_User Source_IP Destination_IP Observed_Activity IOC Evidence Severity\n| sort 0 num(Event_ID)",
         lambda R: "%d events" % len(R)),
        ("Q02", "Severity distribution", "How noisy is the dataset? Count events per severity bucket.", "",
         SPL_BASE + '\n| stats count BY Severity\n| eval order=case(Severity="Critical",1, Severity="High",2, Severity="Medium",3, Severity="Low",4, true(),5)\n| sort 0 order\n| fields - order',
         _e_severity),
        ("Q03", "Critical + High timeline", "The incident backbone: what the SOC must escalate first.", "",
         SPL_BASE + '\n| search Severity IN ("Critical","High")\n| eval ts=strptime(Event_Time,"%m/%d/%Y %H:%M")\n| sort 0 ts, num(Event_ID)\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User Source_IP Destination_IP Observed_Activity Severity',
         lambda R: "%d rows" % _n(R, lambda r: r["Severity"] in ("Critical", "High"))),
    ]),
    ("B", "BEHAVIORAL & ANOMALY-BASED", [
        ("Q04", "External source IP profile", "Public sources only (private 10/8 and 192.168/16 removed). Who is attacking, how often, how severe?", "TA0043 Reconnaissance",
         SPL_BASE + '\n| where match(Source_IP,"^\\d{1,3}(\\.\\d{1,3}){3}$") AND NOT (cidrmatch("10.0.0.0/8",Source_IP) OR cidrmatch("192.168.0.0/16",Source_IP))\n| stats count AS events min(Event_ID) AS first_id max(Event_ID) AS last_id values(Severity) AS severities BY Source_IP\n| sort 0 - events',
         _e_external),
        ("Q05", "C2 / beacon infrastructure 203.0.113.199", "Everything that touches the C2 and exfil endpoint, with the port pulled out of the IOC.", "TA0011 Command and Control",
         SPL_BASE + '\n| search Destination_IP="203.0.113.199" OR Source_IP="203.0.113.199" OR IOC="*203.0.113.199*" OR Evidence="*203.0.113.199*"\n| rex field=IOC "203\\.0\\.113\\.199:(?<c2_port>\\d+)"\n| table Event_ID Event_Time Log_Source Affected_Host Source_IP Destination_IP c2_port Observed_Activity Severity\n| sort 0 num(Event_ID)',
         _e_c2),
        ("Q06", "Suspicious outbound: internal -> external", "Internal 10.x sources talking to non-RFC1918, non-multicast destinations.", "TA0010 / TA0011",
         SPL_BASE + '\n| where match(Source_IP,"^10\\.") AND match(Destination_IP,"^\\d{1,3}(\\.\\d{1,3}){3}$") AND NOT match(Destination_IP,"^(10\\.|192\\.168\\.|224\\.)")\n| stats count AS events values(Severity) AS severities values(Observed_Activity) AS activity BY Source_IP Destination_IP\n| sort 0 - events',
         _e_outbound),
        ("Q07", "Anomalous process / command execution", "Endpoint, Linux and DB host telemetry: Mimikatz, sudo find -exec, shells, insmod rootkit, log wipe, sysrq crash.", "T1003 / T1548 / T1014 / T1070",
         SPL_BASE + '\n| search Log_Source IN ("edr-agent","app-server","db-prod") Observed_Activity IN ("*Mimikatz*","*sudo find*","*shell*","*insmod*","*Anti-forensics*","*sysrq*")\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User Observed_Activity IOC Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: r["Log_Source"] in _PROC_SRC and _anywc(_PROC_PAT, r["Observed_Activity"]))),
        ("Q08", "Lateral movement", "Password spraying, the MS08-067 SMB/445 sweep and the internal phishing blast from the compromised account.", "TA0008 Lateral Movement",
         SPL_BASE + '\n| search Observed_Activity IN ("Lateral movement*","Password spraying*","Internal phishing blast*")\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User Source_IP Destination_IP Observed_Activity Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: _anywc(_LAT_PAT, r["Observed_Activity"]))),
        ("Q09", "Data staging and exfiltration volume", "Staging archive plus the 7-row exfil channel lifecycle; bytes converted to MB.", "TA0009 / TA0010",
         SPL_BASE + '\n| search Observed_Activity IN ("Data staging*","Data exfiltration*","Exfiltration channel*")\n| rex field=Evidence "BytesSent=(?<bytes_sent>\\d+)"\n| eval MB=round(tonumber(bytes_sent)/1024/1024,1)\n| table Event_ID Event_Time Affected_Host Source_IP Destination_IP Observed_Activity bytes_sent MB Severity\n| sort 0 num(Event_ID)',
         _e_exfil),
    ]),
    ("C", "SIGNATURE & IOC", [
        ("Q10", "SSH brute force then success", "Failures versus the accepted login from the same external IP and account.", "T1110 Brute Force",
         SPL_BASE + '\n| search Observed_Activity IN ("SSH brute force*","SSH login accepted*")\n| eval outcome=if(like(Observed_Activity,"SSH login accepted%"),"success","failure")\n| stats count(eval(outcome="failure")) AS failures count(eval(outcome="success")) AS successes min(Event_ID) AS first_id max(Event_ID) AS last_id BY Source_IP Affected_User',
         _e_ssh),
        ("Q11", "Eclipse-RCE signature hunt", "Search every text field for the exploit family name.", "T1190 Exploit Public-Facing App",
         SPL_BASE + '\n| search Observed_Activity="*Eclipse*" OR IOC="*Eclipse*" OR Evidence="*Eclipse*" OR Raw_Log="*Eclipse*"\n| table Event_ID Event_Time Log_Source Affected_Host Source_IP Observed_Activity IOC Severity\n| sort 0 num(Event_ID)',
         _e_eclipse),
        ("Q12", "Malware / tooling indicators", "Known-bad file names: Mimikatz, rootkit module, trojan update.exe, ransomware extension, staged archive.", "TA0002 / TA0003",
         SPL_BASE + '\n| search IOC IN ("*mimikatz*","*gh0st_rootkit*","*update.exe*","*.ghostpulse_locked*","*db_dump_confidential*")\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User IOC Observed_Activity Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: _anywc(_TOOL_PAT, r["IOC"]))),
    ]),
    ("D", "CONTENT & APPLICATION LAYER (WAF / DNS / WEB / MAIL)", [
        ("Q13", "Web edge attack summary", "Everything reported by web-edge-01, grouped by client IP.", "T1190",
         SPL_BASE + '\n| search Log_Source="web-edge-01"\n| stats count values(Observed_Activity) AS activity min(Event_ID) AS first_id max(Event_ID) AS last_id BY Source_IP\n| sort 0 - count',
         _e_webedge),
        ("Q14", "HTTP method abuse", "PUT / PATCH / HEAD / OPTIONS / TRACE / QUERY used by the scripted client.", "T1595 Active Scanning",
         SPL_BASE + '\n| search Source_IP="203.0.113.50"\n| regex Observed_Activity="\\b(PUT|PATCH|HEAD|OPTIONS|TRACE|QUERY)\\b"\n| table Event_ID Event_Time Observed_Activity Evidence Severity\n| sort 0 num(Event_ID)',
         _e_methods),
        ("Q15", "DNS lookups by domain", "Pull the queried domain out of dns-01 events; spot the newly registered one.", "T1071.004",
         SPL_BASE + '\n| search Log_Source="dns-01"\n| rex field=Observed_Activity "(?<domain>[a-z0-9-]+(?:\\.[a-z0-9-]+)+)"\n| stats count values(Affected_Host) AS hosts values(Severity) AS severities BY domain',
         _e_dns),
        ("Q16", "Mail gateway - phishing review", "All mail-edge-01 events: the benign status mail, the spoofed HR lure and the internal blast.", "T1566 Phishing",
         SPL_BASE + '\n| search Log_Source="mail-edge-01"\n| table Event_ID Event_Time Affected_Host Affected_User Observed_Activity IOC Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: r["Log_Source"] == "mail-edge-01")),
    ]),
    ("E", "IDENTITY & ACCESS", [
        ("Q17", "svc_dbadmin account trail", "Brute-forced, used for sudo escalation, abused to send phishing, then used to drop the database.", "T1078 Valid Accounts",
         SPL_BASE + '\n| search Affected_User="svc_dbadmin*"\n| table Event_ID Event_Time Log_Source Affected_Host Source_IP Observed_Activity Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: _wc("svc_dbadmin*", r["Affected_User"]))),
        ("Q18", "Privileged identities in play", "root / SYSTEM / admin activity across all log sources.", "T1068 / T1548",
         SPL_BASE + '\n| search Affected_User IN ("root*","SYSTEM","admin")\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User Observed_Activity IOC Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: _anywc(("root*", "SYSTEM", "admin"), r["Affected_User"]))),
    ]),
    ("F", "LOG CORRELATION & SEVERITY (SIEM / SOAR)", [
        ("Q19", "Attacker pivot across hosts", "Source IPs (Medium and above) that touched more than one host - candidates for a SOAR containment playbook.", "Correlation",
         SPL_BASE + '\n| search Severity IN ("Critical","High","Medium") Source_IP!="N/A"\n| stats count AS events dc(Affected_Host) AS hosts dc(Log_Source) AS sources BY Source_IP\n| where hosts>1\n| sort 0 - events',
         _e_pivot),
        ("Q20", "Host risk score", "Weighted severity score (Critical 10, High 7, Medium 4, Low 1) per affected host.", "Prioritization",
         SPL_BASE + '\n| eval score=case(Severity="Critical",10, Severity="High",7, Severity="Medium",4, Severity="Low",1, true(),0)\n| stats sum(score) AS risk count AS events BY Affected_Host\n| sort 0 - risk\n| head 10',
         _e_risk),
        ("Q21", "Approved / authorized activity (false-positive triage)", "Rows carrying a change ticket, scan job or monitor tag - validate and close, do not escalate.", "Tuning",
         SPL_BASE + '\n| search IOC="*Ticket=*" OR IOC="*ScanJob=*" OR IOC="*Monitor=*"\n| table Event_ID Event_Time Log_Source Affected_Host IOC Observed_Activity Severity\n| sort 0 num(Event_ID)',
         _e_fp),
        ("Q22", "Impact stage", "Defacement, log wipe, DROP DATABASE, ransomware and the kernel crash chain.", "TA0040 Impact",
         SPL_BASE + '\n| search Observed_Activity IN ("Web defacement*","Anti-forensics*","Production database dropped*","Ransomware impact*","Kernel critical fault*","Destructive payload*","Kernel panic*")\n| table Event_ID Event_Time Log_Source Affected_Host Affected_User Observed_Activity Severity\n| sort 0 num(Event_ID)',
         lambda R: "%d rows" % _n(R, lambda r: _anywc(_IMPACT_PAT, r["Observed_Activity"]))),
        ("Q23", "Alert intensity per minute", "Timechart of Medium+ severity; the 08:16 SSH brute-force burst should stand out.", "Visualization",
         SPL_BASE + '\n| search Severity IN ("Critical","High","Medium")\n| timechart span=1m count BY Severity',
         None),
    ]),
]


# ---- Wireshark display filters -------------------------------------------------
def _tcp(pf):
    return pf["kind"] == "tcp"


def _syn_only(pf):
    return _tcp(pf) and bool(pf["flags"] & 0x02) and not pf["flags"] & 0x10


def _has(pf, needle: bytes) -> bool:
    return needle in pf["raw"]


def _http_req(pf):
    return _tcp(pf) and (pf["sport"] in (80, 8080) or pf["dport"] in (80, 8080)) and pf["payload"].startswith(_HTTP_METHODS)


def _addr(pf, ip):
    return pf.get("src") == ip or pf.get("dst") == ip


WS_LIBRARY = [
    ("A", "ANOMALOUS TCP FLAGS & PORTS", [
        ("W01", "Connection attempts (SYN only)", "tcp.flags.syn == 1 && tcp.flags.ack == 0",
         "Every client-initiated handshake. Pair with Q04/Q13 to see who knocks.", _syn_only),
        ("W02", "Refused / reset connections", "tcp.flags.reset == 1",
         "RST,ACK replies: closed ports during the multi-port scan.", lambda pf: _tcp(pf) and bool(pf["flags"] & 0x04)),
        ("W03", "Graceful teardowns (FIN)", "tcp.flags.fin == 1",
         "Connection closures: compare handshake/teardown symmetry per stream.", lambda pf: _tcp(pf) and bool(pf["flags"] & 0x01)),
        ("W04", "SYN flood / multi-port scan sources", "ip.src == 198.51.100.0/24 && tcp.flags.syn == 1 && tcp.flags.ack == 0",
         "Spoofed-range SYNs to 80, 443, 8080, 22, 3389 and 5432 on web-edge-01 (Q-set: Event 77).",
         lambda pf: _syn_only(pf) and pf["src"].startswith("198.51.100.")),
        ("W05", "Victim answering a scan with resets", "ip.src == 198.51.100.45 && tcp.flags.reset == 1",
         "Closed-port responses from 198.51.100.45.", lambda pf: _tcp(pf) and pf["src"] == "198.51.100.45" and bool(pf["flags"] & 0x04)),
        ("W06", "Oversized frames", "frame.len > 5000",
         "Jumbo payloads: bulk transfer and the 9,401-byte telemetry record for the 430 MB exfil.", lambda pf: pf["len"] > 5000),
    ]),
    ("B", "ATTACKER & C2 INFRASTRUCTURE", [
        ("W07", "Recon / exploit source 203.0.113.50", "ip.addr == 203.0.113.50",
         "All web probing, method abuse, Eclipse-RCE and SQLi traffic.", lambda pf: _addr(pf, "203.0.113.50")),
        ("W08", "C2 and exfil endpoint 203.0.113.199", "ip.addr == 203.0.113.199",
         "Reverse shell (:4444), CONNECT tunnel and the covert 443 channel.", lambda pf: _addr(pf, "203.0.113.199")),
        ("W09", "Reverse shell port 4444", "tcp.port == 4444",
         "Follow TCP Stream to read the shell session.", lambda pf: _tcp(pf) and 4444 in (pf["sport"], pf["dport"])),
        ("W10", "SSH brute-force attempts", "ip.src == 203.0.113.77 && tcp.dstport == 22 && tcp.flags.syn == 1 && tcp.flags.ack == 0",
         "One SYN per login attempt: 10 failures plus the accepted session.",
         lambda pf: _syn_only(pf) and pf["src"] == "203.0.113.77" and pf["dport"] == 22),
        ("W11", "SMB/445 lateral sweep", "tcp.port == 445",
         "MS08-067 style worm sweep; the stream carries an enriched IDS alert.", lambda pf: _tcp(pf) and 445 in (pf["sport"], pf["dport"])),
        ("W12", "Covert exfil channel (10.0.4.50 <-> C2)", "ip.addr == 10.0.4.50 && ip.addr == 203.0.113.199",
         "Handshake, covert stream and teardown of the exfil tunnel.", lambda pf: _addr(pf, "10.0.4.50") and _addr(pf, "203.0.113.199")),
        ("W13", "PostgreSQL sessions (5432)", "tcp.port == 5432",
         "svc_dbadmin login and the DROP DATABASE session path.", lambda pf: _tcp(pf) and 5432 in (pf["sport"], pf["dport"])),
    ]),
    ("C", "APPLICATION PAYLOAD & CONTENT", [
        ("W14", "All HTTP requests", "http.request",
         "Request line of every HTTP request (ports 80 / 8080).", _http_req),
        ("W15", "HTTP POST requests", 'http.request.method == "POST"',
         "Eclipse-RCE gateway POST and the SQLi login.", lambda pf: _http_req(pf) and pf["payload"].startswith(b"POST ")),
        ("W16", "Unusual HTTP methods", 'http.request.method in {"PUT" "PATCH" "HEAD" "OPTIONS" "TRACE"}',
         "Method enumeration by Custom-Python/3.9.", lambda pf: _http_req(pf) and pf["payload"].split(b" ", 1)[0] in (b"PUT", b"PATCH", b"HEAD", b"OPTIONS", b"TRACE")),
        ("W17", "Non-standard method QUERY", 'frame contains "QUERY /api"',
         "Raw search because some Wireshark builds do not know the QUERY method.", lambda pf: _has(pf, b"QUERY /api")),
        ("W18", "Eclipse exploit user-agent", 'frame contains "Eclipse-Payload"',
         "The RCE request header.", lambda pf: _has(pf, b"Eclipse-Payload")),
        ("W19", "NOP-sled shellcode text (\\x90 x2)", "frame contains 5c:78:39:30:5c:78:39:30",
         "Literal backslash-x90 sequence in the exploit token (hex search avoids escaping rules).", lambda pf: _has(pf, b"\\x90\\x90")),
        ("W20", "HTTP CONNECT tunnel to C2", 'frame contains "CONNECT 203.0.113.199"',
         "Proxy tunnel allowed to the C2 on 443.", lambda pf: _has(pf, b"CONNECT 203.0.113.199")),
        ("W21", "Reverse-shell commands and output", 'frame contains "uid=0(SYSTEM)" || frame contains "id; uname -a"',
         "Attacker recon commands and the SYSTEM-level reply.", lambda pf: _has(pf, b"uid=0(SYSTEM)") or _has(pf, b"id; uname -a")),
        ("W22", "Phishing infrastructure", 'frame contains "hr-update-portal.com"',
         "Spoofed sender domain in SMTP and host logs.", lambda pf: _has(pf, b"hr-update-portal.com")),
        ("W23", "Defacement message", 'frame contains "HACKED BY APT-99"',
         "Web defacement payload.", lambda pf: _has(pf, b"HACKED BY APT-99")),
        ("W24", "Credential file access", 'frame contains "db_credentials"',
         "Forwarded host logs about db_credentials.json reads.", lambda pf: _has(pf, b"db_credentials")),
        ("W25", "Destructive database command", 'frame contains "DROP DATABASE"',
         "Production DROP DATABASE evidence in forwarded logs.", lambda pf: _has(pf, b"DROP DATABASE")),
        ("W26", "Conficker / MS08-067 alert text", 'frame contains "MS08-067"',
         "Enriched IDS alert in the SMB stream and logs.", lambda pf: _has(pf, b"MS08-067")),
        ("W27", "SSH banner", 'frame contains "SSH-2.0"',
         "Cleartext SSH identification strings.", lambda pf: _has(pf, b"SSH-2.0")),
    ]),
    ("D", "DNS, ARP, UDP & LOW-LEVEL", [
        ("W28", "DNS for the newly registered domain", 'dns.qry.name contains "vendor.example"',
         "Query and response for updates.vendor.example.",
         lambda pf: bool(pf.get("dns")) and "vendor.example" in pf["dns"]["name"]),
        ("W29", "ARP gateway spoof", "arp.opcode == 2 && arp.src.hw_mac == 52:54:00:12:34:56",
         "Gateway identity override by a non-VRRP MAC (compare with the approved VRRP failover frame).",
         lambda pf: pf["kind"] == "arp" and pf["op"] == 2 and pf["sha"] == "52:54:00:12:34:56"),
        ("W30", "All ARP replies", "arp.opcode == 2",
         "Includes the benign VRRP failover and the spoof.", lambda pf: pf["kind"] == "arp" and pf["op"] == 2),
        ("W31", "ICMP and IGMP", "icmp || igmp",
         "Gateway health checks plus the multicast membership report.", lambda pf: pf["kind"] in ("icmp", "igmp")),
        ("W32", "Forwarded host logs (syslog 514)", "udp.port == 514",
         "Host and EDR events shipped to the SIEM collector; readable with Follow UDP Stream.",
         lambda pf: pf["kind"] == "udp" and 514 in (pf["sport"], pf["dport"])),
        ("W33", "NetFlow / telemetry (UDP 2055)", "udp.port == 2055",
         "Flood and exfil telemetry records.", lambda pf: pf["kind"] == "udp" and 2055 in (pf["sport"], pf["dport"])),
        ("W34", "QUIC (UDP 443)", "udp.port == 443",
         "Initial long-header packet.", lambda pf: pf["kind"] == "udp" and 443 in (pf["sport"], pf["dport"])),
    ]),
]


def _e_comment(fr_list, needle: bytes):
    return sum(1 for f in fr_list if needle in f.comment)


def _event_filter_note() -> str:
    return ("Every frame carries a pcapng packet comment '[Event_ID=N | time | Severity=...]' that ties it to the Splunk row.\n"
            "      Wireshark 4.2+ uses the field pkt_comment; older builds call it frame.comment.")


def _print_header(title: str, subtitle: str) -> None:
    width = min(term_width(), 100)
    out()
    out(paint("  " + title, BOLD, BRIGHT_CYAN) + paint("  " + subtitle, DARK_GRAY))
    out(paint("  " + "\u2500" * (width - 4), DARK_GRAY))


def _group_header(letter: str, title: str) -> None:
    out()
    out("  " + paint("[%s]" % letter, BOLD, COOL_BLUE) + " " + paint(title, BOLD, SKY_BLUE))


def cmd_queries() -> None:
    R = rows_as_dicts()
    total = sum(len(g[2]) for g in SPL_LIBRARY)
    _print_header("SPLUNK SPL QUERY LIBRARY", "%d hunting queries - zero-day scenario" % total)
    out(paint("  Upload %s via Splunk Add Data (index=main). Set the time range to All time." % CSV_NAME, SLATE_GRAY))
    out(paint("  Adjust the index/source in the first line if you ingested it elsewhere. Event_Time format: %m/%d/%Y %H:%M", SLATE_GRAY))
    for letter, gtitle, items in SPL_LIBRARY:
        _group_header(letter, gtitle)
        for qid, title, why, mitre, spl, expect in items:
            out()
            tag = paint("%s " % qid, BOLD, BRIGHT_CYAN) + paint(title, BOLD, ICE_WHITE)
            out("   " + tag + (paint("   [%s]" % mitre, DARK_GRAY) if mitre else ""))
            out("   " + paint("# " + why, SLATE_GRAY))
            for line in spl.split("\n"):
                out("   " + paint(line, SKY_BLUE))
            if expect is not None:
                try:
                    out("   " + paint("# expected: " + expect(R), DARK_GRAY))
                except Exception:
                    pass
    out()
    out(paint("  Tip: use Q01 first - the raw log stays the first field on every investigation.", SLATE_GRAY))
    out()


def cmd_filters() -> None:
    parsed = parsed_frames()
    frames = load_frames()
    total = sum(len(g[2]) for g in WS_LIBRARY) + 3
    _print_header("WIRESHARK DISPLAY FILTERS", "%d filters - %d synthetic frames" % (total, len(frames)))
    out(paint("  Open raw_packet/%s in Wireshark and paste a filter into the display filter bar." % PCAP_NAME, SLATE_GRAY))
    out(paint("  'hits' is computed live from the embedded frames (raw-byte logic), so it always matches the capture.", SLATE_GRAY))
    for letter, gtitle, items in WS_LIBRARY:
        _group_header(letter, gtitle)
        for fid, title, filt, note, pred in items:
            hits = sum(1 for pf in parsed if pred(pf))
            out()
            out("   " + paint(fid + " ", BOLD, BRIGHT_CYAN) + paint(title, BOLD, ICE_WHITE) +
                paint("   hits: %d" % hits, DARK_GRAY))
            out("   " + paint(filt, SKY_BLUE))
            out("   " + paint("# " + note, SLATE_GRAY))
    _group_header("E", "CROSS-REFERENCE WITH SPLUNK & CTF DRILLS")
    n36 = _e_comment(frames, b"Event_ID=36 ")
    ctf = sum(1 for f in frames if b"CTF-DRILL" in f.comment)
    ctf_ip = sum(1 for pf in parsed if _addr(pf, "203.0.113.80"))
    entries = [
        ("W35", "Packets that belong to Splunk Event_ID 36", 'pkt_comment contains "Event_ID=36 "   (older: frame.comment)',
         "Eclipse-RCE row from Q11; swap 36 for any Event_ID.", n36),
        ("W36", "All CTF drill traffic (by packet comment)", 'pkt_comment contains "CTF-DRILL"   (older: frame.comment)',
         "Practice streams appended after the incident timeline.", ctf),
        ("W37", "All CTF drill traffic (by host)", "ip.addr == 203.0.113.80",
         "Works on any Wireshark version; then use Follow TCP Stream per service.", ctf_ip),
    ]
    for fid, title, filt, note, hits in entries:
        out()
        out("   " + paint(fid + " ", BOLD, BRIGHT_CYAN) + paint(title, BOLD, ICE_WHITE) + paint("   hits: %d" % hits, DARK_GRAY))
        out("   " + paint(filt, SKY_BLUE))
        out("   " + paint("# " + note, SLATE_GRAY))
    out()
    out(paint("  Note: " + _event_filter_note(), DARK_GRAY))
    out(paint("  Workflow: Statistics > Conversations, then Follow > TCP Stream on any flow of interest.", SLATE_GRAY))
    out()


# --------------------------------------------------------------------------- #
#  Help + command dispatch
# --------------------------------------------------------------------------- #
HELP_ROWS = [
    ("sudo ./threat-sim --run", "Execute multi-stage threat simulation sequence and build datasets. Add --fast to skip the animation."),
    ("sudo ./threat-sim --rawpacket", "Forge and serialize the raw packet stream (735 frames). Optional: add 'tcpdump' for tcpdump-style output."),
    ("sudo ./threat-sim --queries", "Display embedded production-grade Splunk SPL queries for the scenario."),
    ("sudo ./threat-sim --filters", "Display Wireshark display filters for packet analysis."),
    ("sudo ./threat-sim --clean", "Purge generated artifacts and reset the environment."),
    ("status", "Display current simulation and environment health status."),
    ("clear", "Clear the terminal screen."),
    ("help", "Display the command reference menu."),
    ("exit | quit", "Terminate the simulation console."),
]


def _wrap(text: str, width: int) -> list:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines or [""]


def cmd_help() -> None:
    width = term_width()
    left = max(len(r[0]) for r in HELP_ROWS) + 2
    desc_w = max(24, min(width - left - 6, 70))
    out()
    out("  " + paint("COMMAND REFERENCE", BOLD, BRIGHT_CYAN) + paint("  - %s / ZERO DAY EXPLOIT" % APP_NAME, DARK_GRAY))
    out("  " + paint("\u2500" * min(width - 4, left + desc_w + 2), DARK_GRAY))
    for cmd, desc in HELP_ROWS:
        wrapped = _wrap(desc, desc_w)
        out("  " + paint(cmd.ljust(left), BOLD, SKY_BLUE) + paint(wrapped[0], MIST))
        for extra in wrapped[1:]:
            out("  " + " " * left + paint(extra, MIST))
    out()
    out("  " + paint("Also: threat-sim --run --fast skips animation; threat-sim --clean --yes skips the confirmation prompt.", DARK_GRAY))
    out()


def command_not_found(name: str) -> None:
    out(paint("bash: %s: command not found" % name, SLATE_GRAY) + paint("   (type help)", DARK_GRAY))


def dispatch(line: str, session: Session) -> bool:
    """Run one console line. Returns False when the console should exit."""
    line = line.strip()
    if not line:
        return True
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    low = [p.lower() for p in parts]
    if low[0] in ("exit", "quit"):
        return False
    if low[0] == "help":
        cmd_help()
        return True
    if low[0] == "clear":
        clear_screen()
        return True
    if low[0] == "status":
        cmd_status(session)
        return True

    idx = 1 if low[0] == "sudo" else 0
    if idx >= len(low):
        out(paint("usage: sudo ./threat-sim --run | --rawpacket | --queries | --filters | --clean", SLATE_GRAY))
        return True
    prog = low[idx]
    if prog not in ("./threat-sim", "threat-sim", "./threat-sim.py"):
        command_not_found(parts[idx])
        return True
    args = low[idx + 1:]
    if not args:
        out(paint("usage: sudo ./threat-sim --run | --rawpacket | --queries | --filters | --clean", SLATE_GRAY))
        return True
    flag, rest = args[0], args[1:]
    if flag == "--run" and (not rest or rest == ["--fast"]):
        cmd_run(session, fast=bool(rest))
    elif flag == "--rawpacket" and (not rest or rest == ["tcpdump"]):
        cmd_rawpacket(session, "tcpdump" if rest else "tshark")
    elif flag == "--queries" and not rest:
        cmd_queries()
    elif flag == "--filters" and not rest:
        cmd_filters()
    elif flag == "--clean" and (not rest or rest in (["--yes"], ["-y"])):
        cmd_clean(session, assume_yes=bool(rest))
    elif flag in ("--help", "-h"):
        cmd_help()
    elif flag in ("--run", "--rawpacket", "--queries", "--filters", "--clean"):
        out(paint("threat-sim: unexpected argument '%s' for %s" % (" ".join(rest), flag), SLATE_GRAY))
    else:
        out(paint("threat-sim: unrecognized option '%s'" % parts[idx + 1], SLATE_GRAY) + paint("   (type help)", DARK_GRAY))
    return True


def _rl(prompt: str) -> str:
    """Wrap ANSI sequences so readline measures the prompt correctly."""
    if readline is None or not USE_COLOR:
        return prompt
    return re.sub(r"(\033\[[0-9;]*m)", "\001\\1\002", prompt)


def make_prompt() -> str:
    top = (paint("\u250C\u2500\u2500(", SLATE_GRAY) + paint("%s@%s" % (PROMPT_USER, PROMPT_HOST), BOLD, SKY_BLUE) +
           paint(")-[", SLATE_GRAY) + paint("~", BRIGHT_CYAN) + paint("]", SLATE_GRAY))
    bottom = paint("\u2514\u2500", SLATE_GRAY) + paint("$ ", BOLD, SKY_BLUE)
    return _rl("\n" + top + "\n" + bottom)


def main() -> int:
    session = Session()
    try:
        startup_sequence()
    except KeyboardInterrupt:
        out()
    while True:
        try:
            line = input(make_prompt())
        except EOFError:
            out()
            break
        except KeyboardInterrupt:
            out("^C")
            continue
        try:
            if not dispatch(line, session):
                break
        except KeyboardInterrupt:
            out("^C")
        except DataIntegrityError as exc:
            session.last_error = str(exc)
            fail_line("Integrity check failed: %s" % exc)
        except Exception as exc:                      # keep the console alive on any command error
            session.last_error = "%s: %s" % (type(exc).__name__, exc)
            fail_line("Command error - %s" % session.last_error)
    out()
    out(paint("  Session closed.", SKY_BLUE) + paint("  Stay frosty, analyst.", DARK_GRAY))
    out(paint("  BLACKICE THREAT LAB - developed by %s" % AUTHOR, DARK_GRAY))
    out()
    return 0


# --------------------------------------------------------------------------- #
#  EMBEDDED SYNTHETIC DATA  (zlib + base64; byte-exact, verified by SHA-256)
#  _CSV_B64  : JSON array of 101 CSV rows (header + 100 events)
#  _PCAP_B64 : frame table - 735 x (timestamp_us, packet comment, raw Ethernet frame)
# --------------------------------------------------------------------------- #
_CSV_B64 = (
    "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"
)

_PCAP_B64 = (
    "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"
    "nvzqK3GUKi37et+SUepDScmlraOZRwotWMKX8LUs0B5840FLG9StYVROiVtpau+n4lZuJYxIJax3LY6KgUTZXKQ0L6SNzrSy"
    "kCZcaXrkcTkhUDo3LLn43atmMogBASAGhDFhTMMYKxACQgGSo+LsqLG+EGUQWkmbcM7KSlqcEWOMZfPBEKP43axWRsLaUprl"
    "EHHBF5htB2WIBkE+P9SOVN4B29Jm35qet3mzDRMGmhlBWeKozVkwHYn81ZFWJJwStOGbHq9uuimWzCFLPFm9+Js4OUaTKaSO"
    "1PkRaQaD1s/dnW75w93y+evhmiFKlUruLnLjW3vyOnvcG2usscYaa6yxxhprrLHGGmusscYaa6yxxhprrLHGGmusscYaa6yx"
    "xhpr/x+s8Ip5U9G4dvZuKmKwq6tdFvgSbSo6kk7Z1eWnbB7XBG0qqhINgHkTEXwH480RgRq1AUrlyXK1pB/SYH5kh7tGYSAN"
    "PL1BR8oz0F1OgXIDmarR5foZN2/K5BlaUkcmE92Vajn6V5lOM8i9r1LtIXSLlqv1moxA9KwPohMRrdEY0pWGD+8VRqpTDWl+"
    "hCdfiDYYhfeTsPafMvZiZo011lhjjTXWWGONNdZYY4011lhjjTXWWGONNdZYY4011lhjjTXWWGPt/4M5u60ynY3P/Cys0k4N"
    "LdPBZFyQh0+92mp5oFRck+yo1ZPQsaE7dwBAxKwyPYugHNQyPXuMC2ZgpT9b7lJbPQmqbYrO50JK+cM+gV+ZqZ2J1W6hVYv8"
    "uh0A/+VGtYPLy6+2HYhWdB4rNRRmYck/UUKhKZQ9GTsYSh51YwuWvMPicR5YHEWyL0VyqDpFozM+iUOusv5gD2WylscXEPJM"
    "tNcPP8gjI1WuUyjl6FjRYmclwjcwnksqlUYSYZpUpRqd6yoOiSYk+OgyIrxHgFgSIJUGB5kPB5TGBAYGS6VFx0b2n+dvepjH"
    "V/hhHrkQfsyHh3msTcUP85hyrNdCh8WrToleB9QgE1e0flsvi/Nu/LuHXavUec+9febEvIl3U16eXhU3+a/aKVW6Hctb23Nf"
    "Rl6jtT2Xf3njZbNvRvyd3+GA6SEo2cW9JqDzmuVRmR99CIpBpU/Q6jQ5uZSHoMDg5fE94Avp4CuJlWqDTq4mDegwN61cneum"
    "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"
    "1lhjjTXWWGONNdZYY+3/gznrz9Md7cfsjKxST1G0/fgyLliJT8OaZXmY1IXlF096vkFH+9WuDgAx/zzdAYp2imZ2QhkXfIsF"
    "z7Tc0eT5BopegY7vQoL5ez6Dl8skehUWPYNWNPKyIwD+t8/THaBYfl62enpa0QGK1PhYjZXnUeJjBVT/FrsbKpfUukB3IJ+I"
    "Trnl0ctlPZBPVEy6p8AU0edXCC0O5FuDFZMmxS5HAzk7EmZd5qPLDx3IV3NF6UfYJXpdoDuQrxxIikeOUTlN5IiKIgcymWi+"
    "wzTJiMQUOYHb7umSIJEAHch3Nah0Gm38BboD+eyloQmpkuNi7UA+ywHjgu8x4lDKgAkgpgKFmLw9APnERdMmy5/b2IdSxgP5"
    "Ph5xbdaAtQjg1UtagEavC2sFGTdZyg5Gjajg4Xn8wLrO+wi/J7+sXDuibtVrV5akOX8/4wF3AKFq1Uu8f8CNig6rD0wQXf2e"
    "9L637UnVpjXWLEj6tXeFrucO6v0Day6o+NdhzZze9aa06K7rt3Hzn7PYmsoaa6yxxhprrLHGGmusscYaa6yxxhprrLHGGmus"
    "scYaa6yxxhprrLHG2v8Hc75u3kHk1+6z7CCyfZdXO1ewDj/S00DZ5aVI+IrzI9pB9KML3kHEOdP+4sGEfpWl+5x61z9mePfN"
    "yQvzrinaNZzrvLJTcmHrRuIz6n8aa1x/mz7l8liXv2b4vt35YI+sVSVZXrf0x/9UGlvr2M9ZPcaP2XHgxq4rX9TKWHXwG0Gn"
    "cNXoikOHpc8YRK49VaNayOlOrs0cZum3+j494v2iTpJ3W7dXk468eDk8ZJr7KK8rtybNe965aqs9SVvI2j+vTiroIv9nWfiS"
    "ro8P3Nl6elVh9cn86S2U9z03Rd1/yHO++aCD21W93tFjucPmO02qhUztt1uwd0J6hW3nzjXZszS69x+15q4571J4qT13n2+D"
    "R64L17+e2Urx6/WDY7hrDtXsuqdfTWW/Kc1PxA66WzC6ReGcPlmjRn8d43n/VIP1X12uMu0Ff0a7n7PVp/avfCUeGytc2yDR"
    "cX/76oVX+M4qsuWZa187NO/XIfQCL7qNbHLoTMW+mt0mXP95yL0p08gvljz66reOQ3k3G1wPz6lTOGjZ88nrbjseXnft4P4n"
    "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"
    "nTTU9fLQcef7ffWO9WTyIz+Mr5YL5tfO+vAB2ZPsl9ceid29ZF/7jksLn540v2hmj+vnvn87hXDUPri866Z7t31bkPpH380/"
    "Kpjxay2PpP1xbCyT++XncRO/GG2xdHjhr80V666tUyenHiBlsuh2yERD2MGHSCbd5YTdaSqB7S8CqFBuspURdim4SCdTaHQC"
    "sUSXKc/VabJkwiQRrslTStEAAbgTR2+zQfdt01tquWYrCMbu8QaFRitLy1GCkJruZ66vMRYjoa6kmesVINiNUKgDx0KhNsGM"
    "j+Rbz/XeYc+WXft2+/jW64+ePzQyofpF/Mz2VS0+KlrdrWz1Ctc7o+57+clDxddin256nLlStKz62luixX2nPfNrnrBPC+HG"
    "s+qri44N3PVb6aP5j5Uq7pnRrrB2WvlD84nxK9qs+2ZapWrYPmzGW9RMn0Kml1D9E3Ce+JaasXimQosn6G2mhCp+QhmhNzvL"
    "/OyNmc14D4pGf41mbxuxUa8XQdG0yYYt13uY7Zbc33pPtxbTBmjOnvl+x66jY8ur9le+Ztv/gnr82C9snUw3jc3LlZ0FnW7k"
    "Sz48u/DixvOf1H0pbtvG8OOs1c3l3+/+ZLruR1bz1on3de79U6+MLieHzd7Tcrn2bfmFV14obyZrtbZ9HnH63SPnFV0Xj5gz"
    "b04NP/OVhAtfzPmhJHG+wjR8S0XaognNXxn43u5RE/UPtdw5dJUVb7+0aORVcdPje/dv+s2oX3a216y0oV0eznpqbN3PDz27"
    "1/7mecHZ6R+P3dW/VXvj+Q2Xum385eT/mu9Z8sgvR5at3Fi9seP10cOPvL7ylcMr+rXXF9elztw2XLrzy5ht7McvKxnLzz8y"
    "d3FsBu/JPic2iYquTHyTMfyJsfkTn27Sbkxpn0lj8381rJMPMy5kvjTyxsQ41sdbumh/WPTu/snTbohdhQZN3iMlMX93/FQr"
    "KBzcbc/uEbbsfp3LFT36dTrX5r39PxX9UKUbMf/Pj+7pfmTjadnWpm0e+4jPOTk8+8rbT3aatNDaus1l16AXr+5JOtNjVHZ+"
    "t8EvnfvroaEH4nrnDH02bfuoNgU9/rZLnkjvMHacZXWb2el72r/zdM5vn1df3tps8OUF98ueuPL+M21TlfMuX/58Vf/RB2a1"
    "3iO6fGrIRXkT5i7z/rfkcx2Jf6c9IniSvSaj5eXnTbqSFhc/3MzNemRgq1/X3Huqblo/5uZ3WlWs5v84YNUrcddK2qV++OuC"
    "G62yrw8YLXv84ffeScn9oJwfd2/Gk8848iwv97kmXdXjzN6liz4+ucZ4ZPnf+Jm3qHb7nCZ31KgFPB6en+3J+uLolb3JJMb7"
    "0KKHfOhb2V8vwt5qeQJa9GNLkEU3KTnVLnu5yxGrvvlE1y/fe29q4keLTZ/re5a8+8iovlsyhmz70X6k9ePNRgzI+iu2qdyx"
    "4bMD7Z7dc+iHlV81jx10YXTK1N0tdz/8onEDa8u6PevzO//+66wfBl1qLzjY9a83vh+z4JHV2cYnujx73rJFMWb69893Wd1m"
    "l2LzyZWD9j++jjv5qZY/Vf2586GHF/2SmHq4fdrVTxfEXJx4oHIF3vzsjWrlukd4pX2fP97pxQV/pH3w9vXrA+5/Qffzmw8+"
    "8er991T0VFds6F3zyL6WXy6e/t1704r7pa1+7b6dW65OODMqcQqvw8M1349eaW/6PK5/dnrZoJTLObJO26aMOXZszNbB1Tdu"
    "rtm3hD00f36vPs4jL9XVvfrT/UUHD3cc+tkHizpe+bRA+sPKRQW/7TJsad3qyK6sNw50+W7Voeq3/2o2+3jCwzOaPLZX8Gjb"
    "+c2fGzH6+toqqyK76SfWoYOy26p23rcyt1ntpBeHHT/6Q1wv9tf720i1FadiX0+p+/qLDs9tyxF2W3l43oXP9+6YN6nkyvAh"
    "rr7t5l3mddCMvf/E5LdeLjY1LVxpOpCTYejxvPDcyAcOvz/errn68sollglft+ueMWDYpuKrwhczvn3s9OaduzRf9ly1tc/W"
    "j9ImpUwmanOM3Uq/qV3ysOHh07x5Tx3o2SOlSYzgnSeW7x7NPHH4l+tPDTdf6Xh0WauaZV99dI13qunx1r16866+0OnhPr1X"
    "PTh3QfNp0uHPfdCb2+P8C2s3XLuRuu69QTP/3nlMuHvhjGrzoi8YMQ9+cHDcDtGrZ3scPlKx+N2/4u4xnpgUt+7HB7Ymqy8s"
    "4Yo3p184bB/L2jM04XnJrsKq95/rN/2LFZ9t+nCv89OJc85synxR47iyl5u8Pu3N73VL2xKLnTGDc1/5Jv3sX1u+fmhw9VNb"
    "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"
    "RUu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0REu0/H8ouZ9S84dSOt+V+UPhz/HqHM/Y"
    "AucP/TGINsfrx96Dagvg/KHkYjR/iHGoYuA3L++Nj7GZ+J/16HS+m/bV5sn7e94zZu1zL634rvrFZjunvXzv2ekjbw7+etzQ"
    "VnWy5OKp3aft2PvWR998sbLpGebG336LXf9yzjzDka3YNOaLF3WflqsP/PXoXt3TNXHnjr7cTNJz/2x5xoK1xMj4SYMOH/+Y"
    "e3+nNw4+1DHmY/PitZ9NmTv4zV38jmXzxhssPNaSYVeK234QX9zu19q4b4WzrZdcYwoPpm9b/2lrXb/m9+wkLm/bMLdrz4f6"
    "jO58rcf11itKPuv898XX9pZpVjcTrRn9cpnp+tXyz3tIut3brvcWyZ/x8h/3jd05eMvC0m6Hz1yp2jXxsa7DLqXlfjp1T+y9"
    "be4b2d3Al8k//zb+oLlHXqfd++5fkBSrGM/U7ozt+r8DP9dmfiea+Werlx9ZcLVq/7199o3e1GIP31w9+96dqacGz84wZDgr"
    "Kucr961aXdb8at9lj7/1C79v95UlzXb8OOWMpulz39x8+q03J8xae6j/x07B5s8f6npRNiPFJWO+xXlm/mOxrqSbC6UvNNk4"
    "flXzyfGs4lZrv/3zrTOM7W9aFT3PlJYOKB/bquPNn55/fi6X2WpgYeZ7X48dv2zmL0+2e1A2cGSL+bILr5XPqFi6LXH2S7ym"
    "P7Uc/+hPnX4vsmeVvz13xyTuN79V1x2tPLLt2kN6PLvtkpXR2hkt0RIt0RIt0RIt0RIt0RIt0RIt0RIt0RIt0RIt0RIt0RIt"
    "0RIt0RIt0RIt0RIt0RIt/x8KPp2cxOW4HftZBTuMshFbjbEZW9HOVTrfjZ9qCw4+M/VnuFP8nOsYxttEgrbeVtCR7SbGZmxD"
    "gJ/2nWk29WcAuh/cagsCTj19F6TcKNDbEeiigKChlK9hmKr5BgS65k5JOeROZ55jP+n2sQMhH0yzj34A/SkkboAcb00if8V3"
    "yzn/08IEfNrG9nB/QxIw3CmP3IUyAa90mZ0mDtos0mHQW3C+mEdtZkge6JbEFfO5fB4P/KSIhALyFNP6d0XiFLTv5mvdMuCW"
    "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"
)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        out()
        sys.exit(130)
