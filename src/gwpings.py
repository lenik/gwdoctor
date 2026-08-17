#!/usr/bin/env python3
# Copyright (C) 2026 Lenik <gwdoctor@bodz.net>
# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import argparse
import concurrent.futures
import curses
import gettext
import http.client
import json
import locale
import os
import random
import re
import shlex
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Sequence, TextIO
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
    list_name: str = ""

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
    list_name: str = ""
    status: str = ""
    weight: int = DEFAULT_WEIGHT
    political: int = 0
    inappropriative: int = 0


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
    out.write("  -t, --tui              ")
    out.write(_("use ncurses TUI (default when interactive)\n"))
    out.write("  -g, --gui              ")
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
        return replace(item, list_name=item.list_name or "-")
    raise ValueError(f"list line requires a URL: {text!r}")


def load_list_file(path: Path, file_defaults: Attrs | None = None) -> list[Target]:
    defaults = file_defaults or Attrs()
    list_name = path.stem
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
            targets.append(replace(item, list_name=list_name))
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
) -> list[Target]:
    return [
        t
        for t in targets
        if t.political < political_max and t.inappropriative < inappropriative_max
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


StatusCallback = Callable[[str], None]


def _emit_status(on_status: StatusCallback | None, text: str) -> None:
    if on_status is not None:
        on_status(text)


def _icmp_probe(
    host: str,
    timeout: float,
    count: int = DEFAULT_ICMP_COUNT,
    on_status: StatusCallback | None = None,
) -> ProbeResult:
    count = max(1, count)
    wait = max(1, int(max(timeout / count, 1)))
    _emit_status(on_status, _("resolve"))
    try:
        socket.getaddrinfo(host, None)
    except OSError:
        _emit_status(on_status, _("error: resolve"))
        return ProbeResult(url=host, latency_ms=None, loss_pct=100.0, status=_("error: resolve"))

    _emit_status(on_status, _("ping"))
    cmd = ["ping", "-n", "-c", str(count), "-W", str(wait), host]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(timeout, 1.0) + 2.0,
            check=False,
        )
    except subprocess.TimeoutExpired:
        _emit_status(on_status, _("error: timeout"))
        return ProbeResult(url=host, latency_ms=None, loss_pct=100.0, status=_("error: timeout"))
    except OSError:
        _emit_status(on_status, _("error: ping"))
        return ProbeResult(url=host, latency_ms=None, loss_pct=100.0, status=_("error: ping"))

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
        latency = float(m_rtt.group(2))
    else:
        times = [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", text)]
        if times:
            latency = statistics.mean(times)

    if loss >= 100.0:
        status = _("error: unreachable")
    else:
        status = _("good")
    _emit_status(on_status, status)
    return ProbeResult(url=host, latency_ms=latency, loss_pct=loss, status=status)


def _http_probe(
    url: str,
    timeout: float,
    user_agent: str,
    on_status: StatusCallback | None = None,
) -> ProbeResult:
    target = url if "://" in url else f"https://{url}"
    parsed = urlparse(target)
    scheme = (parsed.scheme or "https").lower()
    host = parsed.hostname
    if not host:
        _emit_status(on_status, _("error: bad URL"))
        return ProbeResult(url=target, latency_ms=None, loss_pct=100.0, status=_("error: bad URL"))
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    started = time.perf_counter()
    conn: http.client.HTTPConnection | None = None
    try:
        _emit_status(on_status, _("resolve"))
        socket.getaddrinfo(host, port)

        _emit_status(on_status, _("connecting"))
        if scheme == "https":
            context = ssl.create_default_context()
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=context
            )
        elif scheme == "http":
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        else:
            _emit_status(on_status, _("error: scheme"))
            return ProbeResult(
                url=target, latency_ms=None, loss_pct=100.0, status=_("error: scheme")
            )
        conn.connect()

        _emit_status(on_status, _("send GET"))
        conn.request(
            "GET",
            path,
            headers={"User-Agent": user_agent, "Accept": "*/*", "Connection": "close"},
        )

        _emit_status(on_status, _("recv resp"))
        resp = conn.getresponse()
        resp.read(1024)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if 200 <= resp.status < 400:
            status = _("good")
            loss = 0.0
        else:
            status = _("error: HTTP {code}").format(code=resp.status)
            loss = 100.0
        _emit_status(on_status, status)
        return ProbeResult(url=target, latency_ms=elapsed_ms, loss_pct=loss, status=status)
    except TimeoutError:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        status = _("error: timeout")
        _emit_status(on_status, status)
        return ProbeResult(url=target, latency_ms=elapsed_ms, loss_pct=100.0, status=status)
    except Exception as e:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        err = type(e).__name__
        status = _("error: {err}").format(err=err)
        _emit_status(on_status, status)
        return ProbeResult(url=target, latency_ms=elapsed_ms, loss_pct=100.0, status=status)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def probe_target(
    target: Target,
    *,
    http_get: bool,
    timeout: float,
    user_agent: str,
    on_status: StatusCallback | None = None,
) -> ProbeResult:
    old_to = socket.getdefaulttimeout()
    socket.setdefaulttimeout(max(timeout, 1.0))
    try:
        if http_get:
            result = _http_probe(target.url, timeout, user_agent, on_status=on_status)
        else:
            result = _icmp_probe(target.host, timeout, on_status=on_status)
    finally:
        socket.setdefaulttimeout(old_to)
    return ProbeResult(
        url=target.url,
        latency_ms=result.latency_ms,
        loss_pct=result.loss_pct,
        doc=target.doc,
        list_name=target.list_name,
        status=result.status,
        weight=target.weight,
        political=target.political,
        inappropriative=target.inappropriative,
    )


def run_probes(
    targets: Sequence[Target],
    *,
    http_get: bool,
    timeout: float,
    user_agent: str,
    jobs: int,
    on_result=None,
    on_status=None,
    should_cancel=None,
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    if not targets:
        return results
    workers = max(1, min(jobs, len(targets)))
    url_order = {t.url: i for i, t in enumerate(targets)}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        futs = {}
        for t in targets:

            def make_status(tgt: Target):
                def _status(text: str) -> None:
                    if on_status is not None:
                        on_status(tgt, text)

                return _status

            futs[
                pool.submit(
                    probe_target,
                    t,
                    http_get=http_get,
                    timeout=timeout,
                    user_agent=user_agent,
                    on_status=make_status(t),
                )
            ] = t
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
                t = futs[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = ProbeResult(
                        url=t.url,
                        latency_ms=None,
                        loss_pct=100.0,
                        doc=t.doc,
                        list_name=t.list_name,
                        status=_("error"),
                        weight=t.weight,
                        political=t.political,
                        inappropriative=t.inappropriative,
                    )
                results.append(res)
                if on_result is not None:
                    on_result(res)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    results.sort(key=lambda r: url_order.get(r.url, 10**9))
    return results


def format_tsv(results: Sequence[ProbeResult]) -> str:
    lines = ["list\tweight\tpolitical\tinappropriate\turl\tstatus\tlatency\tloss\tdoc"]
    for r in results:
        lat = "" if r.latency_ms is None else f"{r.latency_ms:.3f}"
        doc = r.doc.replace("\t", " ").replace("\n", " ")
        lines.append(
            f"{r.list_name}\t{r.weight}\t{r.political}\t{r.inappropriative}\t"
            f"{r.url}\t{r.status}\t{lat}\t{r.loss_pct:.3f}\t{doc}"
        )
    return "\n".join(lines) + "\n"


def format_json(results: Sequence[ProbeResult]) -> str:
    payload = [
        {
            "list": r.list_name,
            "weight": r.weight,
            "political": r.political,
            "inappropriate": r.inappropriative,
            "url": r.url,
            "status": r.status,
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
        num_task: int,
        jobs: int,
        timeout: float,
        http_get: bool,
        user_agent: str,
        catalog: list[Target],
    ) -> None:
        self.political = political
        self.inappropriative = inappropriative
        self.num_task = num_task
        self.jobs = jobs
        self.timeout = timeout
        self.http_get = http_get
        self.user_agent = user_agent
        self.catalog = catalog
        self.focus = 0  # which slider
        self.results: list[ProbeResult] = []
        # During a run: table row tuple (see _table_row_from_*)
        self.live_rows: list[tuple] = []
        self.progress_done = 0
        self.progress_total = 0
        self.status = _("Ready. Press Enter/r to run, q to quit.")
        self.running = False

    @property
    def sliders(self) -> list[tuple[str, int, int, int | None]]:
        # name, value, min, max (None = unbounded)
        return [
            ("political", self.political, 0, 100),
            ("inappropriative", self.inappropriative, 0, 100),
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
        elif name == "num-task":
            self.num_task = new
        elif name == "jobs":
            self.jobs = new

    def eligible(self) -> list[Target]:
        return filter_targets(
            self.catalog,
            political_max=self.political,
            inappropriative_max=self.inappropriative,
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


# Table columns:
# List | Weight | Political | Inappropriate | URL | status | latency | loss | doc
COL_LIST = 0
COL_WEIGHT = 1
COL_POLITICAL = 2
COL_INAPPROPRIATE = 3
COL_URL = 4
COL_STATUS = 5
COL_LAT = 6
COL_LOSS = 7
COL_DOC = 8


def _table_row_from_target(t: Target, status: str = "") -> tuple:
    return (
        t.list_name,
        t.weight,
        t.political,
        t.inappropriative,
        t.url,
        status,
        None,
        None,
        t.doc,
    )


def _table_row_from_result(r: ProbeResult) -> tuple:
    return (
        r.list_name,
        r.weight,
        r.political,
        r.inappropriative,
        r.url,
        r.status,
        r.latency_ms,
        r.loss_pct,
        r.doc,
    )


def _format_latency(latency_ms: float | None) -> str:
    return "-" if latency_ms is None else f"{latency_ms:.1f}"


def _format_loss(loss_pct: float | None) -> str:
    return "-" if loss_pct is None else f"{loss_pct:.1f}%"


def _format_table_row(row: tuple, *, header: bool = False) -> str:
    """Fixed-width aligned table row for TUI."""
    list_w, w_w, p_w, i_w, url_w, st_w, lat_w, loss_w = (
        8,
        6,
        9,
        13,
        28,
        14,
        8,
        7,
    )
    list_name, weight, political, inappropriate, url, status, latency, loss, doc = row
    if header:
        return (
            f"{str(list_name)[:list_w]:<{list_w}}  "
            f"{str(weight)[:w_w]:>{w_w}}  "
            f"{str(political)[:p_w]:>{p_w}}  "
            f"{str(inappropriate)[:i_w]:>{i_w}}  "
            f"{str(url)[:url_w]:<{url_w}}  "
            f"{str(status)[:st_w]:<{st_w}}  "
            f"{str(latency)[:lat_w]:>{lat_w}}  "
            f"{str(loss)[:loss_w]:>{loss_w}}  "
            f"{doc}"
        )
    lat_s = _format_latency(latency if isinstance(latency, float) else None)
    if isinstance(loss, float):
        loss_s = _format_loss(loss)
    else:
        loss_s = "-"
    return (
        f"{str(list_name)[:list_w]:<{list_w}}  "
        f"{int(weight):>{w_w}}  "
        f"{int(political):>{p_w}}  "
        f"{int(inappropriate):>{i_w}}  "
        f"{str(url)[:url_w]:<{url_w}}  "
        f"{str(status)[:st_w]:<{st_w}}  "
        f"{lat_s:>{lat_w}}  "
        f"{loss_s:>{loss_w}}  "
        f"{doc}"
    )


def _table_heading() -> str:
    return _format_table_row(
        (
            _("List"),
            _("Weight"),
            _("Political"),
            _("Inappropriate"),
            _("URL"),
            _("status"),
            _("latency"),
            _("loss"),
            _("doc"),
        ),
        header=True,
    )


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
        heading = _table_heading()
        rows_src: list[str] = []
        if state.running and state.live_rows:
            for live in state.live_rows:
                rows_src.append(_format_table_row(live))
        elif state.results:
            for res in state.results:
                rows_src.append(_format_table_row(_table_row_from_result(res)))
        else:
            for t in state.eligible():
                rows_src.append(_format_table_row(_table_row_from_target(t)))
        try:
            stdscr.addstr(row, 0, heading[: w - 1], curses.A_UNDERLINE)
        except curses.error:
            pass
        row += 1
        for line in rows_src[-(max(1, h - row - 2)) :]:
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
                state.live_rows = [
                    _table_row_from_target(t, _("queued")) for t in picks
                ]
                url_index = {t.url: i for i, t in enumerate(picks)}
                total = len(picks)
                state.progress_done = 0
                state.progress_total = total
                state.status = _("Probing {n} targets...").format(n=total)
                draw(stdscr)

                def on_status(tgt: Target, text: str) -> None:
                    idx = url_index.get(tgt.url)
                    if idx is None:
                        return
                    row = list(state.live_rows[idx])
                    row[COL_STATUS] = text
                    state.live_rows[idx] = tuple(row)

                def on_result(res: ProbeResult) -> None:
                    state.progress_done += 1
                    state.status = _("Probing {done}/{total}...").format(
                        done=state.progress_done, total=total
                    )
                    idx = url_index.get(res.url)
                    if idx is not None:
                        state.live_rows[idx] = _table_row_from_result(res)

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

                got = run_probes(
                    picks,
                    http_get=state.http_get,
                    timeout=state.timeout,
                    user_agent=state.user_agent,
                    jobs=state.jobs,
                    on_result=on_result,
                    on_status=on_status,
                    should_cancel=should_cancel,
                )
                state.results = got
                state.live_rows = []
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

    NUM_TASK_CHOICES = ["5", "10", "20", "50", "100", "200"]
    JOBS_CHOICES = ["1", "2", "4", "5", "8", "10", "16", "32", "64"]

    class GwpingsFrame(wx.Frame):
        # List | Weight | Political | Inappropriate | URL | status | latency | loss | doc
        COL_LIST = COL_LIST
        COL_WEIGHT = COL_WEIGHT
        COL_POLITICAL = COL_POLITICAL
        COL_INAPPROPRIATE = COL_INAPPROPRIATE
        COL_URL = COL_URL
        COL_STATUS = COL_STATUS
        COL_LAT = COL_LAT
        COL_LOSS = COL_LOSS
        COL_DOC = COL_DOC

        def __init__(self) -> None:
            super().__init__(None, title="gwpings", size=(1280, 720))
            self._cancel = False
            self._worker: threading.Thread | None = None
            self._sort_col = self.COL_LIST
            self._sort_asc = True
            # row: (list, weight, political, inappropriate, url, status, latency, loss, doc)
            self._row_data: list[tuple] = []
            self._showing_results = False
            self._url_to_row: dict[str, int] = {}

            panel = wx.Panel(self)
            root = wx.BoxSizer(wx.VERTICAL)

            meta = wx.BoxSizer(wx.HORIZONTAL)
            self.mode_choice = wx.Choice(panel, choices=["ICMP", "HTTP GET"])
            self.mode_choice.SetSelection(1 if state.http_get else 0)
            self.mode_choice.Bind(wx.EVT_CHOICE, lambda _e: self._refresh_info())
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

            grid = wx.FlexGridSizer(2, 3, 8, 8)
            grid.AddGrowableCol(1, 1)
            self.sliders: dict[str, wx.Slider] = {}
            self.slider_labels: dict[str, wx.StaticText] = {}
            for key, title, value in (
                ("political", _("Political"), state.political),
                ("inappropriative", _("Inappropriative"), state.inappropriative),
            ):
                grid.Add(wx.StaticText(panel, label=title), 0, wx.ALIGN_CENTER_VERTICAL)
                slider = wx.Slider(
                    panel, value=int(value), minValue=0, maxValue=100, style=wx.SL_HORIZONTAL
                )
                label = wx.StaticText(panel, label=str(int(value)), size=(48, -1))
                self.sliders[key] = slider
                self.slider_labels[key] = label
                slider.Bind(wx.EVT_SLIDER, self._on_slider)
                grid.Add(slider, 1, wx.EXPAND)
                grid.Add(label, 0, wx.ALIGN_CENTER_VERTICAL)
            root.Add(grid, 0, wx.EXPAND | wx.LEFT | wx.RIGHT, 8)

            opts = wx.BoxSizer(wx.HORIZONTAL)
            opts.Add(
                wx.StaticText(panel, label=_("Num tasks")),
                0,
                wx.ALIGN_CENTER_VERTICAL | wx.RIGHT,
                6,
            )
            self.num_task_combo = wx.ComboBox(
                panel,
                choices=NUM_TASK_CHOICES,
                style=wx.CB_DROPDOWN,
                value=str(state.num_task),
            )
            if str(state.num_task) not in NUM_TASK_CHOICES:
                self.num_task_combo.Append(str(state.num_task))
                self.num_task_combo.SetValue(str(state.num_task))
            opts.Add(self.num_task_combo, 0, wx.RIGHT, 16)
            opts.Add(
                wx.StaticText(panel, label=_("Jobs")),
                0,
                wx.ALIGN_CENTER_VERTICAL | wx.RIGHT,
                6,
            )
            self.jobs_combo = wx.ComboBox(
                panel,
                choices=JOBS_CHOICES,
                style=wx.CB_DROPDOWN,
                value=str(state.jobs),
            )
            if str(state.jobs) not in JOBS_CHOICES:
                self.jobs_combo.Append(str(state.jobs))
                self.jobs_combo.SetValue(str(state.jobs))
            opts.Add(self.jobs_combo, 0, wx.RIGHT, 16)
            opts.Add(
                wx.StaticText(panel, label=_("Timeout (s)")),
                0,
                wx.ALIGN_CENTER_VERTICAL | wx.RIGHT,
                6,
            )
            self.timeout_spin = wx.SpinCtrlDouble(
                panel, min=0.1, max=3600.0, initial=float(state.timeout), inc=0.5
            )
            self.timeout_spin.SetDigits(1)
            opts.Add(self.timeout_spin, 0)
            root.Add(opts, 0, wx.EXPAND | wx.ALL, 8)

            self.status_label = wx.StaticText(panel, label=state.status)
            root.Add(self.status_label, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 8)

            self.gauge = wx.Gauge(panel, range=100, style=wx.GA_HORIZONTAL)
            root.Add(self.gauge, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 8)

            self.list = wx.ListCtrl(panel, style=wx.LC_REPORT | wx.LC_SINGLE_SEL)
            self.list.AppendColumn(_("List"), format=wx.LIST_FORMAT_LEFT, width=70)
            self.list.AppendColumn(_("Weight"), format=wx.LIST_FORMAT_RIGHT, width=70)
            self.list.AppendColumn(_("Political"), format=wx.LIST_FORMAT_RIGHT, width=80)
            self.list.AppendColumn(
                _("Inappropriate"), format=wx.LIST_FORMAT_RIGHT, width=100
            )
            self.list.AppendColumn(_("URL"), format=wx.LIST_FORMAT_LEFT, width=280)
            self.list.AppendColumn(_("Status"), format=wx.LIST_FORMAT_LEFT, width=120)
            self.list.AppendColumn(_("Latency"), format=wx.LIST_FORMAT_RIGHT, width=80)
            self.list.AppendColumn(_("Loss"), format=wx.LIST_FORMAT_RIGHT, width=70)
            self.list.AppendColumn(_("Doc"), format=wx.LIST_FORMAT_LEFT, width=160)
            self.list.Bind(wx.EVT_LIST_COL_CLICK, self._on_col_click)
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
            self._load_catalog_rows()
            self.Centre()

        def _on_slider(self, _evt) -> None:
            for key, slider in self.sliders.items():
                self.slider_labels[key].SetLabel(str(slider.GetValue()))
            self._apply_controls_to_state()
            self._refresh_info()
            if not self._showing_results and not (self._worker and self._worker.is_alive()):
                self._load_catalog_rows()

        def _parse_positive_int(self, raw: str, fallback: int) -> int:
            try:
                value = int(str(raw).strip(), 10)
            except ValueError:
                return fallback
            return value if value >= 1 else fallback

        def _apply_controls_to_state(self) -> None:
            state.political = self.sliders["political"].GetValue()
            state.inappropriative = self.sliders["inappropriative"].GetValue()
            state.num_task = self._parse_positive_int(
                self.num_task_combo.GetValue(), state.num_task
            )
            state.jobs = self._parse_positive_int(self.jobs_combo.GetValue(), state.jobs)
            state.timeout = float(self.timeout_spin.GetValue())
            state.http_get = self.mode_choice.GetSelection() == 1

        def _refresh_info(self) -> None:
            self._apply_controls_to_state()
            eligible = state.eligible()
            self.info_label.SetLabel(
                _("catalog={cat} eligible={elig}").format(
                    cat=len(state.catalog), elig=len(eligible)
                )
            )

        def _set_status(self, text: str) -> None:
            self.status_label.SetLabel(text)

        def _set_progress(self, done: int, total: int) -> None:
            self.gauge.SetRange(max(total, 1))
            self.gauge.SetValue(min(done, total))

        def _load_catalog_rows(self) -> None:
            self._showing_results = False
            eligible = state.eligible()
            self._row_data = [_table_row_from_target(t) for t in eligible]
            self._sort_and_fill()
            self._set_status(
                _("Loaded {n} list entries.").format(n=len(eligible))
                if eligible
                else _("No eligible targets.")
            )

        def _fill_list_from_rows(self) -> None:
            self.list.DeleteAllItems()
            self._url_to_row = {}
            for row in self._row_data:
                (
                    list_name,
                    weight,
                    political,
                    inappropriate,
                    url,
                    status,
                    lat,
                    loss,
                    doc,
                ) = row
                idx = self.list.InsertItem(self.list.GetItemCount(), list_name or "")
                self.list.SetItem(idx, self.COL_WEIGHT, str(weight))
                self.list.SetItem(idx, self.COL_POLITICAL, str(political))
                self.list.SetItem(idx, self.COL_INAPPROPRIATE, str(inappropriate))
                self.list.SetItem(idx, self.COL_URL, url)
                self.list.SetItem(idx, self.COL_STATUS, status or "")
                self.list.SetItem(idx, self.COL_LAT, _format_latency(lat))
                self.list.SetItem(idx, self.COL_LOSS, _format_loss(loss))
                self.list.SetItem(idx, self.COL_DOC, doc or "")
                self._url_to_row[url] = idx

        def _sort_key(self, row: tuple, col: int):
            val = row[col]
            if val is None or val == "":
                return (1, 0, "")
            if isinstance(val, (int, float)):
                return (0, float(val), "")
            return (0, 0, str(val).lower())

        def _sort_and_fill(self) -> None:
            reverse = not self._sort_asc
            self._row_data.sort(
                key=lambda row: self._sort_key(row, self._sort_col),
                reverse=reverse,
            )
            self._fill_list_from_rows()

        def _on_col_click(self, evt) -> None:
            col = evt.GetColumn()
            if col < 0:
                return
            if col == self._sort_col:
                self._sort_asc = not self._sort_asc
            else:
                self._sort_col = col
                self._sort_asc = True
            self._sort_and_fill()

        def _update_row_status(self, url: str, status: str) -> None:
            idx = self._url_to_row.get(url)
            if idx is None:
                return
            for i, row in enumerate(self._row_data):
                if row[self.COL_URL] == url:
                    updated = list(row)
                    updated[self.COL_STATUS] = status
                    self._row_data[i] = tuple(updated)
                    break
            self.list.SetItem(idx, self.COL_STATUS, status)

        def _apply_result_row(self, res: ProbeResult) -> None:
            new_row = _table_row_from_result(res)
            for i, row in enumerate(self._row_data):
                if row[self.COL_URL] == res.url:
                    self._row_data[i] = new_row
                    break
            idx = self._url_to_row.get(res.url)
            if idx is None:
                return
            self.list.SetItem(idx, self.COL_STATUS, res.status)
            self.list.SetItem(idx, self.COL_LAT, _format_latency(res.latency_ms))
            self.list.SetItem(idx, self.COL_LOSS, _format_loss(res.loss_pct))

        def _show_results(self, results: list[ProbeResult]) -> None:
            self._showing_results = True
            self._row_data = [_table_row_from_result(r) for r in results]
            self._sort_and_fill()

        def _on_cancel(self, _evt) -> None:
            self._cancel = True
            self._set_status(_("Cancelling..."))

        def _set_controls_enabled(self, enabled: bool) -> None:
            self.run_btn.Enable(enabled)
            self.cancel_btn.Enable(not enabled)
            self.mode_choice.Enable(enabled)
            for slider in self.sliders.values():
                slider.Enable(enabled)
            self.num_task_combo.Enable(enabled)
            self.jobs_combo.Enable(enabled)
            self.timeout_spin.Enable(enabled)

        def _on_run(self, _evt) -> None:
            if self._worker and self._worker.is_alive():
                return
            self._apply_controls_to_state()
            eligible = state.eligible()
            picks = weighted_sample(eligible, state.num_task)
            if not picks:
                self._set_status(_("No eligible targets."))
                self._load_catalog_rows()
                return

            self._cancel = False
            self._showing_results = True
            # Show selected tasks immediately; latency/loss fill when each finishes.
            self._row_data = [
                _table_row_from_target(t, _("queued")) for t in picks
            ]
            self._sort_col = self.COL_LIST
            self._sort_asc = True
            self._fill_list_from_rows()

            total = len(picks)
            self._set_progress(0, total)
            self._set_status(_("Probing {n} targets...").format(n=total))
            self._set_controls_enabled(False)

            done_count = {"n": 0}

            def on_status(tgt: Target, text: str) -> None:
                wx.CallAfter(self._update_row_status, tgt.url, text)

            def on_result(res: ProbeResult) -> None:
                def ui() -> None:
                    self._apply_result_row(res)
                    done_count["n"] += 1
                    self._set_progress(done_count["n"], total)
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
                    on_status=on_status,
                    should_cancel=lambda: self._cancel,
                )

                def finish() -> None:
                    state.results = got
                    self._show_results(got)
                    self._set_progress(len(got), total)
                    if self._cancel:
                        self._set_status(_("Cancelled: {n} results.").format(n=len(got)))
                    else:
                        self._set_status(_("Done: {n} results.").format(n=len(got)))
                    self._set_controls_enabled(True)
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
