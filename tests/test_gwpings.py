from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from gwpings import (
    Attrs,
    ProbeResult,
    Target,
    filter_targets,
    format_json,
    format_tsv,
    load_list_file,
    parse_attrs,
    parse_line_arg,
    parse_list_arg,
    parse_list_line,
    weighted_sample,
)


class ParseAttrsTests(unittest.TestCase):
    def test_compact_and_spaced(self) -> None:
        a = parse_attrs("-p30 -i 70 --weight=200")
        self.assertEqual(a.political, 30)
        self.assertEqual(a.inappropriative, 70)
        self.assertEqual(a.weight, 200)

    def test_inherits_base(self) -> None:
        base = Attrs(weight=50, political=1, inappropriative=2)
        a = parse_attrs("-p10", base)
        self.assertEqual(a.weight, 50)
        self.assertEqual(a.political, 10)
        self.assertEqual(a.inappropriative, 2)

    def test_doc_attr(self) -> None:
        a = parse_attrs('-d 油管 --doc="YouTube"')
        # last --doc wins
        self.assertEqual(a.doc, "YouTube")
        b = parse_attrs("-p30 -d 油管")
        self.assertEqual(b.political, 30)
        self.assertEqual(b.doc, "油管")


class ParseListLineTests(unittest.TestCase):
    def test_defaults_only(self) -> None:
        item = parse_list_line("[-w 80 -p 5]", Attrs())
        self.assertIsInstance(item, Attrs)
        assert isinstance(item, Attrs)
        self.assertEqual(item.weight, 80)
        self.assertEqual(item.political, 5)

    def test_url_with_attrs(self) -> None:
        item = parse_list_line("[-p30]https://www.youtube.com", Attrs())
        self.assertIsInstance(item, Target)
        assert isinstance(item, Target)
        self.assertEqual(item.url, "https://www.youtube.com")
        self.assertEqual(item.political, 30)
        self.assertEqual(item.weight, 100)

    def test_trailing_doc_equals_dash_d(self) -> None:
        a = parse_list_line("https://www.youtube.com # 油管", Attrs())
        b = parse_list_line("[-d 油管] https://www.youtube.com", Attrs())
        assert isinstance(a, Target) and isinstance(b, Target)
        self.assertEqual(a.url, b.url)
        self.assertEqual(a.doc, "油管")
        self.assertEqual(b.doc, "油管")

    def test_attrs_plus_trailing_doc(self) -> None:
        item = parse_list_line("[-p30 -i20] https://www.youtube.com # 油管", Attrs())
        assert isinstance(item, Target)
        self.assertEqual(item.political, 30)
        self.assertEqual(item.inappropriative, 20)
        self.assertEqual(item.doc, "油管")

    def test_trailing_doc_overrides_attr_doc(self) -> None:
        item = parse_list_line("[-d old] https://a.example # new", Attrs())
        assert isinstance(item, Target)
        self.assertEqual(item.doc, "new")

    def test_comment_and_blank(self) -> None:
        self.assertIsNone(parse_list_line("# hi", Attrs()))
        self.assertIsNone(parse_list_line("  ", Attrs()))


class ListFileTests(unittest.TestCase):
    def test_load_with_rolling_defaults(self) -> None:
        text = """
# header
[-w 50 -p 0 -i 0]
[-p10] http://a.example # 甲
http://b.example
[-w 9 -p 40]
http://c.example
"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "t.lst"
            path.write_text(text, encoding="utf-8")
            targets = load_list_file(path)
        self.assertEqual(len(targets), 3)
        self.assertEqual(targets[0].url, "http://a.example")
        self.assertEqual(targets[0].political, 10)
        self.assertEqual(targets[0].weight, 50)
        self.assertEqual(targets[0].doc, "甲")
        self.assertEqual(targets[1].political, 0)
        self.assertEqual(targets[1].weight, 50)
        self.assertEqual(targets[2].political, 40)
        self.assertEqual(targets[2].weight, 9)

    def test_list_arg_prefix(self) -> None:
        attrs, path = parse_list_arg("[-w1000]my.list")
        self.assertEqual(path, Path("my.list"))
        assert attrs is not None
        self.assertEqual(attrs.weight, 1000)

    def test_builtin_gwf_lst_loads(self) -> None:
        path = Path(__file__).resolve().parents[1] / "data" / "gwpings" / "gwf.lst"
        self.assertTrue(path.is_file(), f"missing {path}")
        targets = load_list_file(path)
        self.assertGreater(len(targets), 40)
        youtube = next(t for t in targets if "youtube.com" in t.url)
        self.assertEqual(youtube.doc, "油管")
        self.assertEqual(youtube.political, 30)


class FilterAndSampleTests(unittest.TestCase):
    def test_political_strict_less_than(self) -> None:
        targets = [
            Target("a", political=29, inappropriative=0),
            Target("b", political=30, inappropriative=0),
            Target("c", political=10, inappropriative=40),
        ]
        got = filter_targets(targets, political_max=30, inappropriative_max=30)
        self.assertEqual([t.url for t in got], ["a"])

    def test_weighted_sample_size(self) -> None:
        targets = [Target(f"u{i}", weight=i + 1) for i in range(5)]
        got = weighted_sample(targets, 3)
        self.assertEqual(len(got), 3)
        self.assertEqual(len({t.url for t in got}), 3)


class OutputFormatTests(unittest.TestCase):
    def test_tsv_and_json(self) -> None:
        results = [
            ProbeResult(
                "https://a",
                12.5,
                0.0,
                doc="甲",
                list_name="gwf",
                status="good",
                weight=100,
                political=15,
                inappropriative=15,
            ),
            ProbeResult(
                "https://b",
                None,
                100.0,
                list_name="gwf",
                status="error",
                weight=100,
                political=20,
                inappropriative=20,
            ),
        ]
        tsv = format_tsv(results)
        self.assertIn(
            "list\tweight\tpolitical\tinappropriate\turl\tstatus\tlatency\tloss\tdoc",
            tsv,
        )
        self.assertIn(
            "gwf\t100\t15\t15\thttps://a\tgood\t12.500\t0.000\t甲",
            tsv,
        )
        payload = json.loads(format_json(results))
        self.assertEqual(payload[0]["url"], "https://a")
        self.assertEqual(payload[0]["latency"], 12.5)
        self.assertEqual(payload[0]["doc"], "甲")
        self.assertEqual(payload[0]["list"], "gwf")
        self.assertEqual(payload[0]["status"], "good")
        self.assertEqual(payload[0]["weight"], 100)
        self.assertEqual(payload[0]["political"], 15)
        self.assertEqual(payload[0]["inappropriate"], 15)
        self.assertEqual(payload[1]["latency"], None)
        self.assertEqual(payload[1]["loss"], 100.0)

    def test_line_arg(self) -> None:
        t = parse_line_arg("[-p30 -i5]http://www.youtube.com # 油管")
        self.assertEqual(t.political, 30)
        self.assertEqual(t.inappropriative, 5)
        self.assertEqual(t.doc, "油管")
        self.assertEqual(t.list_name, "-")


class ListNameTests(unittest.TestCase):
    def test_list_file_stem(self) -> None:
        path = Path(__file__).resolve().parents[1] / "data" / "gwpings" / "gwf.lst"
        targets = load_list_file(path)
        self.assertTrue(all(t.list_name == "gwf" for t in targets))


if __name__ == "__main__":
    unittest.main()
