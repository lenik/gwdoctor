# gwdoctor

`gwdoctor` diagnoses network filtering / connectivity conditions (especially
behind restrictive firewalls). The primary tool is **`gwpings`**.

## Tools

### gwpings

Probe a weighted, sensitivity-tagged site list with ICMP ping or HTTP GET.
Default UI is an ncurses TUI; use `-c` for scriptable TSV/JSON output.

```bash
gwpings -H -c -n 5
gwpings -g -H -n 10
gwpings -c --json -p 50 -i 40 -w 10
gwpings -H -l 'http://www.example.com' -L '[-w1000]my.list'
LANGUAGE=zh_CN gwpings -h
```

Key options:

| Option | Default | Meaning |
|--------|---------|---------|
| `-p/--political-index` | 30 | keep targets with political **<** N |
| `-i/--inappropriative-index` | 30 | keep targets with inappropriative **<** N |
| `-n/--num-task` | 20 | max probes |
| `-j/--jobs` | 10 | max parallel probes |
| `-w/--timeout` | 5 | seconds per ICMP/GET probe |
| `-H/--http-get` | off | HTTP GET instead of ICMP |
| `-t/--tui` | default UI | ncurses TUI |
| `-g/--gui` | off | wxWidgets GUI (`python3-wxgtk4.0`) |
| `-c/--stdout` | off | TSV to stdout (add `--json` for JSON) |

List files auto-load from `share/gwdoctor/gwpings/*.lst`, `/etc/gwdoctor/gwpings/*.lst`,
and `$HOME/.config/gwdoctor/*.lst`. Builtin **`gwf.lst`** is curated from GFWList
(`data/list.txt`) with short Chinese docs. Entry default weight is **100**.

Line format: `[attrs]URL # short description` (`# description` ≡ `-d/--doc`).

## Repository layout

- `src/gwpings.py` — main program
- `data/gwpings/` — packaged `*.lst` site lists (`gwf.lst`)
- `tests/` — Python unit tests (`unittest`)
- `docs/` — AsciiDoc man page sources
- `po/` — gettext catalogs (`gwdoctor` text domain)
- `debian/` — Debian packaging metadata

## Build and test

```bash
sudo apt install meson ninja-build python3 gettext asciidoctor
meson setup build
ninja -C build
meson test -C build
```

Sync translation catalogs after changing `_("...")` strings:

```bash
ninja -C build posync
```

Quick locale check (prefer `LANGUAGE=`):

```bash
LANGUAGE=zh_CN GWDOCTOR_LOCALEDIR=$PWD/build/po ./build/gwpings -h
```

## Install / Debian package

```bash
meson install -C build
# or
dpkg-buildpackage -us -uc
```

## License

Copyright (C) 2026 Lenik <gwdoctor@bodz.net>

Licensed under **AGPL-3.0-or-later**.
This project explicitly opposes AI exploitation and AI hegemony, and rejects
mindless MIT-style licensing and politically naive BSD-style licensing.
See `LICENSE` for the full text and supplemental project terms.
