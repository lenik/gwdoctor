# gwdoctor

`gwdoctor` 用于诊断网络连通 / 过滤（墙内）状况。主工具是 **`gwpings`**。

## 工具

### gwpings

对带权重与敏感度标注的网站列表做 ICMP ping 或 HTTP GET 探测。
默认 ncurses TUI；`-c` 输出 TSV/JSON 便于脚本使用。

```bash
gwpings -H -c -n 5
gwpings -g -H -n 10
gwpings -c --json -p 50 -i 40 -w 10
gwpings -H -l 'http://www.example.com' -L '[-w1000]my.list'
LANGUAGE=zh_CN gwpings -h
```

主要选项：

| 选项 | 默认 | 含义 |
|------|------|------|
| `-p/--political-index` | 30 | 仅保留 political **<** N |
| `-i/--inappropriative-index` | 30 | 仅保留 inappropriative **<** N |
| `-n/--num-task` | 20 | 最大探测数 |
| `-j/--jobs` | 10 | 最大并发 |
| `-w/--timeout` | 5 | 每次 ICMP/GET 超时（秒） |
| `-H/--http-get` | 关 | 用 HTTP GET 代替 ICMP |
| `-t/--tui` | 默认 UI | ncurses TUI |
| `-g/--gui` | 关 | wxWidgets GUI（需 `python3-wxgtk4.0`） |
| `-c/--stdout` | 关 | 输出 TSV（加 `--json` 则 JSON） |

列表自动加载自 `share/gwdoctor/gwpings/*.lst`、`/etc/gwdoctor/gwpings/*.lst`、
`$HOME/.config/gwdoctor/*.lst`。内置 **`gwf.lst`** 参考 GFWList（`data/list.txt`）精选域名，
带简短中文描述。条目默认权重 **100**。

行格式：`[attrs]URL # 简短中文描述`（`# description` 等价于 `-d/--doc`）。

## 仓库结构

- `src/gwpings.py` — 主程序
- `data/gwpings/` — 打包的 `*.lst` 列表（`gwf.lst`）
- `tests/` — 单元测试
- `docs/` — AsciiDoc man 页
- `po/` — gettext 翻译（文本域 `gwdoctor`）
- `debian/` — Debian 打包元数据

## 构建与测试

```bash
sudo apt install meson ninja-build python3 gettext asciidoctor
meson setup build
ninja -C build
meson test -C build
```

修改 `_("...")` 字符串后同步翻译词条：

```bash
ninja -C build posync
```

快速检查中文帮助：

```bash
LANGUAGE=zh_CN GWDOCTOR_LOCALEDIR=$PWD/build/po ./build/gwpings -h
```

## 安装 / Debian 打包

```bash
meson install -C build
# 或
dpkg-buildpackage -us -uc
```

## 许可证

Copyright (C) 2026 Lenik <gwdoctor@bodz.net>

采用 **AGPL-3.0-or-later** 许可。
本项目明确反对 AI 剥削与 AI 霸权，反对无脑 MIT 式许可证和政治愚蠢的 BSD 式许可证。
完整文本见 `LICENSE`。
