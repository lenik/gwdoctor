#!/usr/bin/env python3
# Copyright (C) 2026 Lenik <gwdoctor@bodz.net>
# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import argparse
import concurrent.futures
import curses
import gettext
import json
import locale
import os
import random
import re
import shlex
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence, TextIO
from urllib.parse import urlparse


TEXT_DOMAIN = "gwdoctor"

def init_i18n(argv0: str) -> gettext.NullTranslations:
    locale.setlocale(locale.LC_ALL, "")

    localedir = os.environ.get("GWDOCTOR_LOCALEDIR")
    if not localedir and "/" in argv0:
        build_po = Path(argv0).resolve().parent / "po"
        if build_po.is_dir():
            localedir = str(build_po)

    trans = gettext.translation(TEXT_DOMAIN, localedir=localedir, fallback=True)
    trans.install()
    return trans


DEFAULT_POLITICAL = 30
DEFAULT_INAPPROPRIATIVE = 30
DEFAULT_NUM_TASK = 20
DEFAULT_JOBS = 10
DEFAULT_WEIGHT = 100
DEFAULT_TIMEOUT = 5
DEFAULT_ICMP_COUNT = 3
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"
)

BRACKET_RE = re.compile(r"^\s*\[(?P<body>[^\]]*)\]\s*(?P<rest>.*)\s*$")
# "URL # description" — space + hash separates URL from doc (not a full-line comment)
TRAILING_DOC_RE = re.compile(r"^(?P<url>.*?)\s+#\s*(?P<doc>.*)$")


@dataclass(frozen=True)
class Attrs:
    weight: int = DEFAULT_WEIGHT
    political: int = 0
    inappropriative: int = 0
    doc: str = ""


@dataclass(frozen=True)
class Target:
    url: str
    weight: int = DEFAULT_WEIGHT
    political: int = 0
    inappropriative: int = 0
    doc: str = ""

    @property
    def host(self) -> str:
        parsed = urlparse(self.url if "://" in self.url else f"//{self.url}", scheme="")
        host = parsed.hostname or self.url
        return host.strip()


@dataclass(frozen=True)
class ProbeResult:
    url: str
    latency_ms: float | None
    loss_pct: float
    doc: str = ""


def usage(out: TextIO) -> None:
    out.write(
        _(
            "Usage: gwpings [OPTION]...\n"
            "Probe network reachability of sites (ICMP or HTTP GET) to assess\n"
            "current connectivity / filtering conditions.\n"
        )
    )
    out.write("\n")
    out.write("  -p, --political-index NUM\n")
    out.write(
        "                         "
        + _("include targets with political < NUM")
        + f" (default {DEFAULT_POLITICAL})\n"
    )
    out.write("  -i, --inappropriative-index NUM\n")
    out.write(
        "                         "
        + _("include targets with inappropriative < NUM")
        + f" (default {DEFAULT_INAPPROPRIATIVE})\n"
    )
    out.write("  -l, --line LINE        ")
    out.write(_("add a list line (attrs + URL)\n"))
    out.write("  -L, --list LIST        ")
    out.write(_("add a list file; optional leading [attrs]\n"))
    out.write("  -H, --http-get         ")
    out.write(_("use HTTP GET instead of ICMP ping\n"))
    out.write("  -U, --user-agent STR   ")
    out.write(_("HTTP User-Agent (default Windows Edge)\n"))
    out.write("  -n, --num-task NUM     ")
    out.write(_("max targets to probe") + f" (default {DEFAULT_NUM_TASK})\n")
    out.write("  -j, --jobs NUM         ")
    out.write(_("max parallel probes") + f" (default {DEFAULT_JOBS})\n")
    out.write("  -w, --timeout NUM      ")
    out.write(_("per-probe timeout seconds") + f" (default {DEFAULT_TIMEOUT})\n")
    out.write("  -t, --tui             ")
    out.write(_("use ncurses TUI (default when interactive)\n"))
    out.write("  -g, --gui             ")
    out.write(_("use wxWidgets GUI\n"))
    out.write("  -c, --stdout           ")
    out.write(_("print results to stdout (TSV; see --json)\n"))
    out.write("      --json             ")
    out.write(_("with -c, print JSON instead of TSV\n"))
    out.write("  -h, --help             ")
    out.write(_("display this help and exit\n"))
    out.write("      --version          ")
    out.write(_("output version information and exit\n"))
    out.write("\n")
    out.write(_("Report bugs to: <{email}>\n").format(email="gwdoctor@bodz.net"))


def version(out: TextIO) -> None:
    out.write("gwpings dev\n")
    out.write(_("Copyright (C) {year} {author}\n").format(year=2026, author="Lenik"))
    out.write(_("License AGPL-3.0-or-later: <https://www.gnu.org/licenses/agpl-3.0.html>\n"))
    out.write(_("This is free software: you are free to change and redistribute it.\n"))
    out.write(_("This project opposes AI exploitation and AI hegemony.\n"))
    out.write(
        _(
            "This project rejects mindless MIT-style licensing and politically naive "
            "BSD-style licensing.\n"
        )
    )
    out.write(_("There is NO WARRANTY, to the extent permitted by law.\n"))


def _parse_int(raw: str, label: str) -> int:
    try:
        value = int(raw, 10)
    except ValueError as e:
        raise ValueError(f"invalid {label}: {raw!r}") from e
    return value


def _next_attr_value(tokens: list[str], i: int, flag: str) -> tuple[str, int]:
    if i + 1 >= len(tokens):
        raise ValueError(f"missing value for {flag}")
    return tokens[i + 1], i + 2


def parse_attrs(text: str, base: Attrs | None = None) -> Attrs:
    """Parse attribute tokens like ``-p30 -i 10 -d 油管 --weight=200``."""
    cur = base or Attrs()
    weight, political, inappropriative, doc = (
        cur.weight,
        cur.political,
        cur.inappropriative,
        cur.doc,
    )
    s = text.strip()
    if not s:
        return cur

    try:
        tokens = shlex.split(s, posix=True)
    except ValueError as e:
        raise ValueError(f"invalid attribute syntax: {e}") from e

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-w", "--weight"):
            raw, i = _next_attr_value(tokens, i, tok)
            weight = _parse_int(raw, "weight")
            if weight < 0:
                raise ValueError("weight must be >= 0")
            continue
        if tok in ("-p", "--political"):
            raw, i = _next_attr_value(tokens, i, tok)
            political = _parse_int(raw, "political")
            continue
        if tok in ("-i", "--inappropriative"):
            raw, i = _next_attr_value(tokens, i, tok)
            inappropriative = _parse_int(raw, "inappropriative")
            continue
        if tok in ("-d", "--doc"):
            raw, i = _next_attr_value(tokens, i, tok)
            doc = raw
            continue
        if tok.startswith("--weight="):
            weight = _parse_int(tok.split("=", 1)[1], "weight")
            if weight < 0:
                raise ValueError("weight must be >= 0")
            i += 1
            continue
        if tok.startswith("--political="):
            political = _parse_int(tok.split("=", 1)[1], "political")
            i += 1
            continue
        if tok.startswith("--inappropriative="):
            inappropriative = _parse_int(tok.split("=", 1)[1], "inappropriative")
            i += 1
            continue
        if tok.startswith("--doc="):
            doc = tok.split("=", 1)[1]
            i += 1
            continue
        # Compact stuck forms: -p30 -i70 -w100
        m = re.fullmatch(r"-(?P<flag>[wpi])(?P<val>\d+)", tok)
        if m:
            flag, raw = m.group("flag"), m.group("val")
            if flag == "w":
                weight = _parse_int(raw, "weight")
                if weight < 0:
                    raise ValueError("weight must be >= 0")
            elif flag == "p":
                political = _parse_int(raw, "political")
            else:
                inappropriative = _parse_int(raw, "inappropriative")
            i += 1
            continue
        raise ValueError(f"invalid attribute syntax near: {tok!r}")

    return Attrs(
        weight=weight,
        political=political,
        inappropriative=inappropriative,
        doc=doc,
    )


def split_bracket_prefix(text: str) -> tuple[str | None, str]:
    """Return ``(attr_body_or_None, remainder)`` for optional leading ``[...]``."""
    m = BRACKET_RE.match(text)
    if not m:
        return None, text.strip()
    return m.group("body"), m.group("rest").strip()


def split_url_and_doc(text: str) -> tuple[str, str]:
    """Split ``URL # description`` into ``(url, doc)``. Empty doc if absent."""
    m = TRAILING_DOC_RE.match(text.strip())
    if not m:
        return text.strip(), ""
    return m.group("url").strip(), m.group("doc").strip()


def parse_list_line(line: str, defaults: Attrs) -> Target | Attrs | None:
    """Parse one list-file line.

    Returns:
      - ``None`` for blank/comment
      - ``Attrs`` when the line is a defaults-only ``[...]`` block
      - ``Target`` for a URL line

    ``URL # description`` is equivalent to ``[-d/--doc TEXT] URL``.
    """
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    body, rest = split_bracket_prefix(raw)
    if body is not None and not rest:
        return parse_attrs(body, defaults)
    attrs = defaults
    if body is not None:
        attrs = parse_attrs(body, defaults)
    url_part = rest if body is not None else raw
    if not url_part:
        return None
    url, trailing_doc = split_url_and_doc(url_part)
    if not url:
        return None
    doc = trailing_doc if trailing_doc else attrs.doc
    return Target(
        url=url,
        weight=attrs.weight,
        political=attrs.political,
        inappropriative=attrs.inappropriative,
        doc=doc,
    )


def parse_line_arg(text: str, defaults: Attrs | None = None) -> Target:
    item = parse_list_line(text, defaults or Attrs())
    if isinstance(item, Target):
        return item
    raise ValueError(f"list line requires a URL: {text!r}")


def load_list_file(path: Path, file_defaults: Attrs | None = None) -> list[Target]:
    defaults = file_defaults or Attrs()
    targets: list[Target] = []
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            try:
                item = parse_list_line(line, defaults)
            except ValueError as e:
                raise ValueError(f"{path}:{lineno}: {e}") from e
            if item is None:
                continue
            if isinstance(item, Attrs):
                defaults = item
                continue
            targets.append(item)
    return targets


def parse_list_arg(text: str) -> tuple[Attrs | None, Path]:
    body, rest = split_bracket_prefix(text)
    if not rest:
        raise ValueError(f"list path required: {text!r}")
    # Allow optional trailing doc on the path arg; ignore it for path resolution.
    path_text, _doc = split_url_and_doc(rest)
    attrs = parse_attrs(body) if body is not None else None
    return attrs, Path(path_text).expanduser()


def pkg_data_dirs() -> list[Path]:
    dirs: list[Path] = []
    env = os.environ.get("GWDOCTOR_DATADIR")
    if env:
        dirs.append(Path(env) / "gwpings")

    # Meson/FHS: $prefix/share/gwdoctor/gwpings
    for prefix in (sys.prefix, getattr(sys, "base_prefix", sys.prefix)):
        dirs.append(Path(prefix) / "share" / "gwdoctor" / "gwpings")

    # Dev: sibling data/ next to repo src/
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "gwpings"
        if candidate.is_dir():
            dirs.append(candidate)
            break
        candidate = parent / "share" / "gwpings"
        if candidate.is_dir():
            dirs.append(candidate)
            break

    dirs.append(Path("/etc/gwdoctor/gwpings"))
    home = Path.home() / ".config" / "gwdoctor"
    dirs.append(home)
    dirs.append(home / "gwpings")
    return dirs


def discover_list_files() -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for d in pkg_data_dirs():
        if not d.is_dir():
            continue
        for path in sorted(d.glob("*.lst")):
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            found.append(path)
    return found


def filter_targets(
    targets: Sequence[Target],
    *,
    political_max: int,
    inappropriative_max: int,
    min_weight: int = 0,
) -> list[Target]:
    return [
        t
        for t in targets
        if t.political < political_max
        and t.inappropriative < inappropriative_max
        and t.weight >= min_weight
    ]


def weighted_sample(targets: Sequence[Target], k: int, rng: random.Random | None = None) -> list[Target]:
    """Weighted random sample without replacement."""
    rng = rng or random.Random()
    pool = list(targets)
    if k <= 0 or not pool:
        return []
    k = min(k, len(pool))
    chosen: list[Target] = []
    for _ in range(k):
        weights = [max(0, t.weight) for t in pool]
        if sum(weights) <= 0:
            weights = [1] * len(pool)
        pick = rng.choices(pool, weights=weights, k=1)[0]
        chosen.append(pick)
        pool.remove(pick)
    return chosen


def _icmp_probe(host: str, timeout: float, count: int = DEFAULT_ICMP_COUNT) -> ProbeResult:
    # timeout is the overall budget for this probe; split across packets.
    count = max(1, count)
    wait = max(1, int(max(timeout / count, 1)))
    cmd = ["ping", "-n", "-c", str(count), "-W", str(wait), host]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(timeout, 1.0) + 2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ProbeResult(url=host, latency_ms=None, loss_pct=100.0)

    text = proc.stdout + proc.stderr
    loss = 100.0
    m_loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", text)
    if m_loss:
        loss = float(m_loss.group(1))

    latency: float | None = None
    m_rtt = re.search(
        r"(?:rtt|round-trip)[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)",
        text,
        re.IGNORECASE,
    )
    if m_rtt:
        latency = float(m_rtt.group(2))  # avg
    else:
        times = [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", text)]
        if times:
            latency = statistics.mean(times)

    return ProbeResult(url=host, latency_ms=latency, loss_pct=loss)


def _http_probe(url: str, timeout: float, user_agent: str) -> ProbeResult:
    target = url if "://" in url else f"https://{url}"
    req = urllib.request.Request(
        target,
        method="GET",
        headers={"User-Agent": user_agent, "Accept": "*/*"},
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            # Drain a little so we measure more than TLS handshake alone.
            resp.read(1024)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ProbeResult(url=target, latency_ms=elapsed_ms, loss_pct=0.0)
    except Exception:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ProbeResult(url=target, latency_ms=elapsed_ms, loss_pct=100.0)


def probe_target(
    target: Target,
    *,
    http_get: bool,
    timeout: float,
    user_agent: str,
) -> ProbeResult:
    # Bound DNS / connect stalls that ignore urllib/ping waits.
    old_to = socket.getdefaulttimeout()
    socket.setdefaulttimeout(max(timeout, 1.0))
    try:
        if http_get:
            result = _http_probe(target.url, timeout, user_agent)
        else:
            result = _icmp_probe(target.host, timeout)
    finally:
        socket.setdefaulttimeout(old_to)
    return ProbeResult(
        url=target.url,
        latency_ms=result.latency_ms,
        loss_pct=result.loss_pct,
        doc=target.doc,
    )


def run_probes(
    targets: Sequence[Target],
    *,
    http_get: bool,
    timeout: float,
    user_agent: str,
    jobs: int,
    on_result=None,
    should_cancel=None,
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    if not targets:
        return results
    workers = max(1, min(jobs, len(targets)))
    order = {t.url: i for i, t in enumerate(targets)}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futs = {
            pool.submit(
                probe_target,
                t,
                http_get=http_get,
                timeout=timeout,
                user_agent=user_agent,
            ): t
            for t in targets
        }
        pending = set(futs)
        while pending:
            if should_cancel is not None and should_cancel():
                for fut in pending:
                    fut.cancel()
                break
            done, pending = concurrent.futures.wait(
                pending,
                timeout=0.2,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for fut in done:
                if fut.cancelled():
                    continue
                try:
                    res = fut.result()
                except Exception:
                    t = futs[fut]
                    res = ProbeResult(url=t.url, latency_ms=None, loss_pct=100.0, doc=t.doc)
                results.append(res)
                if on_result is not None:
                    on_result(res)
    finally:
        # Don't block TUI shutdown on stuck workers; they die with process.
        pool.shutdown(wait=False, cancel_futures=True)

    results.sort(key=lambda r: order.get(r.url, 10**9))
    return results


def format_tsv(results: Sequence[ProbeResult]) -> str:
    lines = ["url\tlatency\tloss\tdoc"]
    for r in results:
        lat = "" if r.latency_ms is None else f"{r.latency_ms:.3f}"
        doc = r.doc.replace("\t", " ").replace("\n", " ")
        lines.append(f"{r.url}\t{lat}\t{r.loss_pct:.3f}\t{doc}")
    return "\n".join(lines) + "\n"


def format_json(results: Sequence[ProbeResult]) -> str:
    payload = [
        {
            "url": r.url,
            "latency": None if r.latency_ms is None else round(r.latency_ms, 3),
            "loss": round(r.loss_pct, 3),
            "doc": r.doc,
        }
        for r in results
    ]
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


class TuiState:
    def __init__(
        self,
        *,
        political: int,
        inappropriative: int,
        weight: int,
        num_task: int,
        jobs: int,
        timeout: float,
        http_get: bool,
        user_agent: str,
        catalog: list[Target],
    ) -> None:
        self.political = political
        self.inappropriative = inappropriative
        self.weight = weight
        self.num_task = num_task
        self.jobs = jobs
        self.timeout = timeout
        self.http_get = http_get
        self.user_agent = user_agent
        self.catalog = catalog
        self.focus = 0  # which slider
        self.results: list[ProbeResult] = []
        self.status = _("Ready. Press Enter/r to run, q to quit.")
        self.running = False

    @property
    def sliders(self) -> list[tuple[str, int, int, int | None]]:
        # name, value, min, max (None = unbounded)
        return [
            ("political", self.political, 0, 100),
            ("inappropriative", self.inappropriative, 0, 100),
            ("weight", self.weight, 0, None),
            ("num-task", self.num_task, 1, None),
            ("jobs", self.jobs, 1, None),
        ]

    def adjust(self, delta: int) -> None:
        name, value, lo, hi = self.sliders[self.focus]
        new = value + delta
        if new < lo:
            new = lo
        if hi is not None and new > hi:
            new = hi
        if name == "political":
            self.political = new
        elif name == "inappropriative":
            self.inappropriative = new
        elif name == "weight":
            self.weight = new
        elif name == "num-task":
            self.num_task = new
        elif name == "jobs":
            self.jobs = new

    def eligible(self) -> list[Target]:
        return filter_targets(
            self.catalog,
            political_max=self.political,
            inappropriative_max=self.inappropriative,
            min_weight=self.weight,
        )


def _draw_bar(win, y: int, x: int, width: int, value: int, vmax: int, selected: bool) -> None:
    vmax = max(vmax, 1)
    fill = int(round((min(value, vmax) / vmax) * max(width, 1)))
    fill = max(0, min(width, fill))
    bar = "#" * fill + "-" * (width - fill)
    attr = curses.A_REVERSE if selected else curses.A_NORMAL
    try:
        win.addstr(y, x, bar[:width], attr)
    except curses.error:
        pass


def run_tui(state: TuiState) -> int:
    def draw(stdscr) -> None:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        title = "gwpings"
        try:
            stdscr.addstr(0, 0, title[: w - 1], curses.A_BOLD)
            mode = "HTTP GET" if state.http_get else "ICMP"
            stdscr.addstr(0, max(0, w - len(mode) - 1), mode)
        except curses.error:
            pass

        eligible = state.eligible()
        info = _("catalog={cat} eligible={elig}").format(
            cat=len(state.catalog), elig=len(eligible)
        )
        try:
            stdscr.addstr(1, 0, info[: w - 1])
        except curses.error:
            pass

        row = 3
        bar_width = max(10, min(40, w - 28))
        for idx, (name, value, lo, hi) in enumerate(state.sliders):
            selected = idx == state.focus and not state.running
            label = f"{name}: {value}"
            try:
                stdscr.addstr(row, 0, label[:20], curses.A_BOLD if selected else curses.A_NORMAL)
            except curses.error:
                pass
            vmax = 100 if hi == 100 else max(value, 100)
            _draw_bar(stdscr, row, 22, bar_width, value, vmax, selected)
            row += 1

        row += 1
        try:
            stdscr.addstr(row, 0, state.status[: w - 1])
        except curses.error:
            pass
        row += 2
        try:
            stdscr.addstr(
                row,
                0,
                _("Results (doc / url / latency_ms / loss%)")[: w - 1],
                curses.A_UNDERLINE,
            )
        except curses.error:
            pass
        row += 1
        for res in state.results[-(max(1, h - row - 2)) :]:
            lat = "-" if res.latency_ms is None else f"{res.latency_ms:.1f}"
            label = res.doc or res.url
            line = f"{label}  {res.url}  {lat}  {res.loss_pct:.1f}%"
            try:
                stdscr.addstr(row, 0, line[: w - 1])
            except curses.error:
                pass
            row += 1
            if row >= h - 1:
                break

        if state.running:
            help_line = _("Probing... q cancel")
        else:
            help_line = _("Tab focus  Left/Right -/+1  [/] -/+10  Enter/r run  q quit")
        try:
            stdscr.addstr(h - 1, 0, help_line[: w - 1], curses.A_DIM)
        except curses.error:
            pass
        stdscr.refresh()

    def _main(stdscr) -> None:
        curses.curs_set(0)
        stdscr.nodelay(False)
        stdscr.keypad(True)
        cancel = {"flag": False}

        while True:
            draw(stdscr)
            if state.running:
                stdscr.timeout(200)
            else:
                stdscr.timeout(-1)

            ch = stdscr.getch()
            if ch == curses.ERR:
                continue
            if ch in (ord("q"), ord("Q")):
                if state.running:
                    cancel["flag"] = True
                    state.status = _("Cancelling...")
                    draw(stdscr)
                    continue
                break
            if state.running:
                continue
            if ch in (9,):  # Tab
                state.focus = (state.focus + 1) % len(state.sliders)
            elif ch in (curses.KEY_BTAB,):
                state.focus = (state.focus - 1) % len(state.sliders)
            elif ch in (curses.KEY_LEFT, ord("-"), ord("h")):
                state.adjust(-1)
            elif ch in (curses.KEY_RIGHT, ord("+"), ord("="), ord("l")):
                state.adjust(+1)
            elif ch == ord("["):
                state.adjust(-10)
            elif ch == ord("]"):
                state.adjust(+10)
            elif ch in (10, 13, ord("r"), ord("R")):
                eligible = state.eligible()
                picks = weighted_sample(eligible, state.num_task)
                if not picks:
                    state.status = _("No eligible targets.")
                    state.results = []
                    continue
                cancel["flag"] = False
                state.running = True
                state.results = []
                total = len(picks)
                state.status = _("Probing {n} targets...").format(n=total)
                draw(stdscr)

                def on_result(res: ProbeResult) -> None:
                    state.results.append(res)
                    state.status = _("Probing {done}/{total}...").format(
                        done=len(state.results), total=total
                    )

                # Drive probes from a worker so the UI can poll cancel + redraw.
                # Results arrive via on_result; we still block here but wake
                # every 0.2s inside run_probes for cancel checks — so also
                # pump getch in a side fashion by running probes on main with
                # should_cancel that peeks keyboard.
                def should_cancel() -> bool:
                    stdscr.timeout(0)
                    while True:
                        k = stdscr.getch()
                        if k == curses.ERR:
                            break
                        if k in (ord("q"), ord("Q")):
                            cancel["flag"] = True
                    stdscr.timeout(200)
                    if cancel["flag"]:
                        return True
                    draw(stdscr)
                    return False

                state.results = []
                got = run_probes(
                    picks,
                    http_get=state.http_get,
                    timeout=state.timeout,
                    user_agent=state.user_agent,
                    jobs=state.jobs,
                    on_result=on_result,
                    should_cancel=should_cancel,
                )
                # on_result already appended; replace with ordered final list
                state.results = got
                state.running = False
                if cancel["flag"]:
                    state.status = _("Cancelled: {n} results.").format(n=len(state.results))
                else:
                    state.status = _("Done: {n} results.").format(n=len(state.results))

    curses.wrapper(_main)
    return 0


def run_gui(state: TuiState) -> int:
    try:
        import wx
    except ImportError:
        print(
            "gwpings: wxWidgets Python bindings not found (install python3-wxgtk4.0)",
            file=sys.stderr,
        )
        return 1

    class GwpingsFrame(wx.Frame):
        def __init__(self) -> None:
            super().__init__(None, title="gwpings", size=(900, 640))
            self._cancel = False
            self._worker: threading.Thread | None = None

            panel = wx.Panel(self)
            root = wx.BoxSizer(wx.VERTICAL)

            meta = wx.BoxSizer(wx.HORIZONTAL)
            self.mode_choice = wx.Choice(panel, choices=["ICMP", "HTTP GET"])
            self.mode_choice.SetSelection(1 if state.http_get else 0)
            meta.Add(
                wx.StaticText(panel, label=_("Mode")),
                0,
                wx.ALIGN_CENTER_VERTICAL | wx.RIGHT,
                6,
            )
            meta.Add(self.mode_choice, 0, wx.RIGHT, 16)
            self.info_label = wx.StaticText(panel, label="")
            meta.Add(self.info_label, 1, wx.ALIGN_CENTER_VERTICAL)
            root.Add(meta, 0, wx.EXPAND | wx.ALL, 8)

            grid = wx.FlexGridSizer(5, 3, 8, 8)
            grid.AddGrowableCol(1, 1)
            self.sliders: dict[str, wx.Slider] = {}
            self.slider_labels: dict[str, wx.StaticText] = {}
            specs = [
                ("political", _("Political"), state.political, 0, 100),
                ("inappropriative", _("Inappropriative"), state.inappropriative, 0, 100),
                ("weight", _("Min weight"), state.weight, 0, 1000),
                ("num_task", _("Num tasks"), state.num_task, 1, 200),
                ("jobs", _("Jobs"), state.jobs, 1, 64),
            ]
            for key, title, value, lo, hi in specs:
                grid.Add(wx.StaticText(panel, label=title), 0, wx.ALIGN_CENTER_VERTICAL)
                slider = wx.Slider(
                    panel, value=int(value), minValue=lo, maxValue=hi, style=wx.SL_HORIZONTAL
                )
                label = wx.StaticText(panel, label=str(int(value)), size=(48, -1))
                self.sliders[key] = slider
                self.slider_labels[key] = label
                slider.Bind(wx.EVT_SLIDER, self._on_slider)
                grid.Add(slider, 1, wx.EXPAND)
                grid.Add(label, 0, wx.ALIGN_CENTER_VERTICAL)
            root.Add(grid, 0, wx.EXPAND | wx.LEFT | wx.RIGHT, 8)

            timeout_row = wx.BoxSizer(wx.HORIZONTAL)
            timeout_row.Add(
                wx.StaticText(panel, label=_("Timeout (s)")),
                0,
                wx.ALIGN_CENTER_VERTICAL | wx.RIGHT,
                6,
            )
            self.timeout_spin = wx.SpinCtrlDouble(
                panel, min=0.1, max=3600.0, initial=float(state.timeout), inc=0.5
            )
            self.timeout_spin.SetDigits(1)
            timeout_row.Add(self.timeout_spin, 0)
            root.Add(timeout_row, 0, wx.ALL, 8)

            self.status_label = wx.StaticText(panel, label=state.status)
            root.Add(self.status_label, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 8)

            self.list = wx.ListCtrl(panel, style=wx.LC_REPORT | wx.LC_SINGLE_SEL)
            self.list.AppendColumn(_("Doc"), width=120)
            self.list.AppendColumn(_("URL"), width=360)
            self.list.AppendColumn(_("Latency ms"), width=100)
            self.list.AppendColumn(_("Loss %"), width=80)
            root.Add(self.list, 1, wx.EXPAND | wx.LEFT | wx.RIGHT, 8)

            buttons = wx.BoxSizer(wx.HORIZONTAL)
            self.run_btn = wx.Button(panel, label=_("Run"))
            self.cancel_btn = wx.Button(panel, label=_("Cancel"))
            self.cancel_btn.Disable()
            self.quit_btn = wx.Button(panel, label=_("Quit"))
            self.run_btn.Bind(wx.EVT_BUTTON, self._on_run)
            self.cancel_btn.Bind(wx.EVT_BUTTON, self._on_cancel)
            self.quit_btn.Bind(wx.EVT_BUTTON, lambda _evt: self.Close())
            buttons.Add(self.run_btn, 0, wx.RIGHT, 8)
            buttons.Add(self.cancel_btn, 0, wx.RIGHT, 8)
            buttons.AddStretchSpacer(1)
            buttons.Add(self.quit_btn, 0)
            root.Add(buttons, 0, wx.EXPAND | wx.ALL, 8)

            panel.SetSizer(root)
            self._refresh_info()
            self.Centre()

        def _on_slider(self, _evt) -> None:
            for key, slider in self.sliders.items():
                self.slider_labels[key].SetLabel(str(slider.GetValue()))
            self._apply_sliders_to_state()
            self._refresh_info()

        def _apply_sliders_to_state(self) -> None:
            state.political = self.sliders["political"].GetValue()
            state.inappropriative = self.sliders["inappropriative"].GetValue()
            state.weight = self.sliders["weight"].GetValue()
            state.num_task = self.sliders["num_task"].GetValue()
            state.jobs = self.sliders["jobs"].GetValue()
            state.timeout = float(self.timeout_spin.GetValue())
            state.http_get = self.mode_choice.GetSelection() == 1

        def _refresh_info(self) -> None:
            self._apply_sliders_to_state()
            eligible = filter_targets(
                state.catalog,
                political_max=state.political,
                inappropriative_max=state.inappropriative,
                min_weight=state.weight,
            )
            self.info_label.SetLabel(
                _("catalog={cat} eligible={elig}").format(
                    cat=len(state.catalog), elig=len(eligible)
                )
            )

        def _set_status(self, text: str) -> None:
            self.status_label.SetLabel(text)

        def _clear_results(self) -> None:
            self.list.DeleteAllItems()
            state.results = []

        def _append_result(self, res: ProbeResult) -> None:
            state.results.append(res)
            idx = self.list.InsertItem(self.list.GetItemCount(), res.doc or "")
            self.list.SetItem(idx, 1, res.url)
            lat = "-" if res.latency_ms is None else f"{res.latency_ms:.1f}"
            self.list.SetItem(idx, 2, lat)
            self.list.SetItem(idx, 3, f"{res.loss_pct:.1f}")

        def _on_cancel(self, _evt) -> None:
            self._cancel = True
            self._set_status(_("Cancelling..."))

        def _on_run(self, _evt) -> None:
            if self._worker and self._worker.is_alive():
                return
            self._apply_sliders_to_state()
            eligible = filter_targets(
                state.catalog,
                political_max=state.political,
                inappropriative_max=state.inappropriative,
                min_weight=state.weight,
            )
            picks = weighted_sample(eligible, state.num_task)
            if not picks:
                self._set_status(_("No eligible targets."))
                self._clear_results()
                return

            self._cancel = False
            self._clear_results()
            total = len(picks)
            self._set_status(_("Probing {n} targets...").format(n=total))
            self.run_btn.Disable()
            self.cancel_btn.Enable()
            self.mode_choice.Disable()
            for slider in self.sliders.values():
                slider.Disable()
            self.timeout_spin.Disable()

            done_count = {"n": 0}

            def on_result(res: ProbeResult) -> None:
                def ui() -> None:
                    self._append_result(res)
                    done_count["n"] += 1
                    self._set_status(
                        _("Probing {done}/{total}...").format(
                            done=done_count["n"], total=total
                        )
                    )

                wx.CallAfter(ui)

            def work() -> None:
                got = run_probes(
                    picks,
                    http_get=state.http_get,
                    timeout=state.timeout,
                    user_agent=state.user_agent,
                    jobs=state.jobs,
                    on_result=on_result,
                    should_cancel=lambda: self._cancel,
                )

                def finish() -> None:
                    self.list.DeleteAllItems()
                    state.results = got
                    for res in got:
                        idx = self.list.InsertItem(self.list.GetItemCount(), res.doc or "")
                        self.list.SetItem(idx, 1, res.url)
                        lat = "-" if res.latency_ms is None else f"{res.latency_ms:.1f}"
                        self.list.SetItem(idx, 2, lat)
                        self.list.SetItem(idx, 3, f"{res.loss_pct:.1f}")
                    if self._cancel:
                        self._set_status(_("Cancelled: {n} results.").format(n=len(got)))
                    else:
                        self._set_status(_("Done: {n} results.").format(n=len(got)))
                    self.run_btn.Enable()
                    self.cancel_btn.Disable()
                    self.mode_choice.Enable()
                    for slider in self.sliders.values():
                        slider.Enable()
                    self.timeout_spin.Enable()
                    self._refresh_info()

                wx.CallAfter(finish)

            self._worker = threading.Thread(target=work, daemon=True)
            self._worker.start()

    app = wx.App(False)
    frame = GwpingsFrame()
    frame.Show()
    app.MainLoop()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gwpings", add_help=False)
    p.add_argument("-p", "--political-index", type=int, default=DEFAULT_POLITICAL)
    p.add_argument("-i", "--inappropriative-index", type=int, default=DEFAULT_INAPPROPRIATIVE)
    p.add_argument("-l", "--line", action="append", default=[])
    p.add_argument("-L", "--list", action="append", default=[])
    p.add_argument("-H", "--http-get", action="store_true")
    p.add_argument("-U", "--user-agent", default=DEFAULT_USER_AGENT)
    p.add_argument("-n", "--num-task", type=int, default=DEFAULT_NUM_TASK)
    p.add_argument("-j", "--jobs", type=int, default=DEFAULT_JOBS)
    p.add_argument("-w", "--timeout", type=float, default=DEFAULT_TIMEOUT)
    ui = p.add_mutually_exclusive_group()
    ui.add_argument("-t", "--tui", action="store_true", help="ncurses TUI")
    ui.add_argument("-g", "--gui", action="store_true", help="wxWidgets GUI")
    ui.add_argument("-c", "--stdout", action="store_true", help="stdout results")
    p.add_argument("--json", action="store_true")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("--version", action="store_true")
    return p


def collect_targets(lines: Sequence[str], lists: Sequence[str]) -> list[Target]:
    targets: list[Target] = []
    for path in discover_list_files():
        targets.extend(load_list_file(path))
    for spec in lists:
        file_attrs, path = parse_list_arg(spec)
        if not path.is_file():
            raise FileNotFoundError(str(path))
        targets.extend(load_list_file(path, file_attrs))
    for line in lines:
        targets.append(parse_line_arg(line))
    return targets


def main(argv: list[str]) -> int:
    init_i18n(argv[0])
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv[1:])
    except SystemExit as e:
        return int(e.code) if e.code is not None else 1

    if args.help:
        usage(sys.stdout)
        return 0
    if args.version:
        version(sys.stdout)
        return 0

    if args.num_task < 1:
        print(f"{argv[0]}: --num-task must be >= 1", file=sys.stderr)
        return 1
    if args.jobs < 1:
        print(f"{argv[0]}: --jobs must be >= 1", file=sys.stderr)
        return 1
    if args.timeout <= 0:
        print(f"{argv[0]}: --timeout must be > 0", file=sys.stderr)
        return 1

    try:
        catalog = collect_targets(args.line, args.list)
    except (OSError, ValueError) as e:
        print(f"{argv[0]}: {e}", file=sys.stderr)
        return 1

    if not catalog:
        print(f"{argv[0]}: no targets loaded (add *.lst or use -l/-L)", file=sys.stderr)
        return 1

    eligible = filter_targets(
        catalog,
        political_max=args.political_index,
        inappropriative_max=args.inappropriative_index,
    )

    if args.stdout:
        picks = weighted_sample(eligible, args.num_task)
        results = run_probes(
            picks,
            http_get=args.http_get,
            timeout=args.timeout,
            user_agent=args.user_agent,
            jobs=args.jobs,
        )
        sys.stdout.write(format_json(results) if args.json else format_tsv(results))
        return 0

    state = TuiState(
        political=args.political_index,
        inappropriative=args.inappropriative_index,
        weight=0,
        num_task=args.num_task,
        jobs=args.jobs,
        timeout=args.timeout,
        http_get=args.http_get,
        user_agent=args.user_agent,
        catalog=catalog,
    )
    if args.gui:
        return run_gui(state)
    # Default interactive mode is TUI; -t/--tui selects it explicitly.
    return run_tui(state)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
