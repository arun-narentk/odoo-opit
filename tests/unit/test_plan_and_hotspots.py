import json
from pathlib import Path

import pytest

from opit.cli import main
from opit.config import Config
from opit.hotspots import hotspots
from opit.model import Frame, Query, Run, ValidationError, Verdict
from opit.plan import analyze_plan, load_plan
from opit.report import build

PLANS = Path(__file__).parents[1] / "fixtures" / "plans"
PROFILE = Path(__file__).parents[1] / "fixtures" / "odoo20_search_in_loop_10.json"
LIMIT = 10_000_000


@pytest.mark.parametrize(
    ("name", "rules"),
    [
        ("seq_scan", {"seq_scan"}),
        ("index_scan", set()),
        ("disk_sort", {"disk_sort"}),
        ("nested_loop", {"nested_loop", "seq_scan"}),  # b is scanned for id <= 2000
        ("bad_estimate", {"row_estimate", "seq_scan"}),
        ("no_analyze", set()),
    ],
)
def test_real_postgresql_plans(name, rules):
    report = load_plan(PLANS / f"{name}.json", LIMIT)
    assert {note.rule for note in report.notes} == rules
    assert report.analyzed is (name != "no_analyze")


def test_values_in_conditions_are_masked(tmp_path, capsys):
    assert main(["plan", str(PLANS / "seq_scan.json"), "--out", str(tmp_path)]) == 0
    text = capsys.readouterr().out + (tmp_path / "plan.json").read_text()
    assert "n42" not in text and "?" in text
    assert main(["plan", str(PLANS / "no_analyze.json")]) == 0
    out = capsys.readouterr().out
    assert "secret@example.com" not in out and "estimates only" in out


@pytest.mark.parametrize(
    "content",
    ["{", "[]", '{"Plan": 1}', '{"Plan": {}}', '{"Plan": {"Node Type": "x", "Plans": 1}}'],
)
def test_bad_plan(tmp_path, content):
    path = tmp_path / "p.json"
    path.write_text(content)
    with pytest.raises(ValidationError):
        load_plan(path, LIMIT)
    assert main(["plan", str(path)]) == 2


def test_plan_limits(tmp_path):
    with pytest.raises(ValidationError, match="larger"):
        load_plan(PLANS / "seq_scan.json", 10)
    with pytest.raises(ValidationError, match="cannot read"):
        load_plan(tmp_path / "none.json", LIMIT)
    node: dict = {"Node Type": "x"}
    for _ in range(300):
        node = {"Node Type": "x", "Plans": [node]}
    with pytest.raises(ValidationError, match="deeply"):
        analyze_plan({"Plan": node})


def make(times, operation="op"):
    stack = (Frame("/srv/addons/d/m.py", 3, "go", "self.search([])"),)
    queries = tuple(Query(i, f"SELECT c{i} FROM t", t, stack, "h") for i, t in enumerate(times))
    return Run(operation, 1.0, queries)


def test_slow_and_heavy_queries():
    found = hotspots([make([0.2, 0.001])])
    assert [f.verdict for f in found] == [Verdict.SLOW_QUERY, Verdict.HIGH_SQL_TIME]
    assert found[0].location.path == "d/m.py" and found[0].id != found[1].id
    assert hotspots([make([0.2, 0.001])], Config(include_source=False))[0].location.source == ""


def test_small_and_unknown_times_are_quiet():
    assert hotspots([make([0.002, 0.001])]) == []
    assert hotspots([make([None])]) == []
    assert hotspots([Run("op", 1, (Query(0, "SELECT 'x", 9.0),))]) == []


def test_repeat_runs_give_one_finding_from_the_worst():
    found = hotspots([make([0.02]), make([0.05])])
    assert len(found) == 1 and "50.0 ms" in found[0].description


@pytest.mark.parametrize("setting", ["slow_query_seconds", "min_hot_seconds"])
def test_bad_limits(setting):
    with pytest.raises(ValidationError, match=setting):
        Config(**{setting: 0})


def test_validate_command(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"name": "x"}))
    assert main(["validate", str(PROFILE)]) == 0
    assert "10 queries, 0 skipped" in capsys.readouterr().out
    assert main(["validate", str(PROFILE), str(bad)]) == 2
    assert "cannot analyse" in capsys.readouterr().out


def plan_file(tmp_path, name, **extra):
    document = json.loads((PLANS / f"{name}.json").read_text())[0]
    path = tmp_path / f"{name}_copy.json"
    path.write_text(json.dumps([{**document, **extra}]))
    return path


def analyzed(tmp_path, *extra):
    out = tmp_path / "out"
    code = main(["analyze", str(PROFILE), "--out", str(out), *extra])
    report = json.loads((out / "report.json").read_text()) if code == 0 else None
    return code, report, out


def test_plan_shown_under_the_named_finding(tmp_path):
    _, first, _ = analyzed(tmp_path)
    wanted = first["findings"][0]["id"]
    code, report, out = analyzed(tmp_path, "--plan", f"{wanted}={PLANS / 'seq_scan.json'}")
    assert code == 0
    assert [f["id"] for f in report["findings"] if "plans" in f] == [wanted]
    assert "Query plan" in (out / "report.html").read_text()


def test_plan_matched_by_query_text(tmp_path, capsys):
    _, first, _ = analyzed(tmp_path)
    shape = first["findings"][0]["fingerprint"]
    path = plan_file(tmp_path, "seq_scan", **{"Query Text": shape.replace("?+", "1, 2")})
    code, report, _ = analyzed(tmp_path, "--plan", str(path))
    assert code == 0
    assert report["findings"][0]["plans"][0]["matched_by"] == "same query shape"
    assert report["unmatched_plans"] == 0


def test_plan_without_query_text_is_not_guessed(tmp_path, capsys):
    code, report, _ = analyzed(tmp_path, "--plan", str(PLANS / "seq_scan.json"))
    assert code == 0
    assert report["unmatched_plans"] == 1
    assert not any("plans" in f for f in report["findings"])
    assert "matched no finding" in capsys.readouterr().out


def test_unknown_finding_id_is_refused(tmp_path, capsys):
    code, _, _ = analyzed(tmp_path, "--plan", f"nothing={PLANS / 'seq_scan.json'}")
    assert code == 2
    assert "no finding has the id" in capsys.readouterr().err


def test_compare_two_plans(tmp_path, capsys):
    code = main(
        [
            "plan",
            str(PLANS / "seq_scan.json"),
            "--against",
            str(PLANS / "index_scan.json"),
            "--out",
            str(tmp_path),
        ]
    )
    change = json.loads((tmp_path / "plan.json").read_text())["change"]
    assert code == 0
    assert change["shape_changed"]
    assert any(note.startswith("seq_scan") for note in change["resolved_notes"])
    assert not change["new_notes"]
    assert "shape changed: yes" in capsys.readouterr().out


def test_same_plan_twice_has_no_change(tmp_path):
    path = str(PLANS / "disk_sort.json")
    assert main(["plan", path, "--against", path, "--out", str(tmp_path)]) == 0
    change = json.loads((tmp_path / "plan.json").read_text())["change"]
    assert not change["shape_changed"]
    assert not change["new_notes"] + change["resolved_notes"]
    assert change["persistent_notes"]


def test_heavy_repeated_query_is_told_once():
    """A repeated finding with most of the time already says where the time goes."""
    frame = Frame("/addons/demo/models/demo.py", 5, "compute", "rec.search([])")
    repeated = [Query(i, "select a from b where id = 1", 0.05, (frame,)) for i in range(6)]
    config = Config(high_time_share=0.3, medium_time_share=0.2)
    heavy = [Run("op", 0.5, (*repeated, Query(6, "select c from d", 0.02)))]
    assert Verdict.HIGH_SQL_TIME not in {f["verdict"] for f in build(heavy, config)["findings"]}
    alone = [Run("op", 0.5, (Query(0, "select c from d", 0.3),))]
    assert Verdict.HIGH_SQL_TIME in {f["verdict"] for f in build(alone, config)["findings"]}


def test_buffer_notes_and_totals():
    scan = {"Node Type": "Seq Scan", "Relation Name": "t", "Shared Read Blocks": 4000}
    spill = {"Node Type": "Hash", "Temp Written Blocks": 12}
    top = {"Node Type": "Hash Join", "Shared Hit Blocks": 7, "Shared Read Blocks": 4000}
    report = analyze_plan({"Plan": {**top, "Plans": [scan, spill]}})
    assert [note.rule for note in report.notes] == ["buffer_reads", "temp_blocks"]
    assert (report.blocks_hit, report.blocks_read) == (7, 4000)


def test_compare_shows_plan_change(tmp_path, capsys):
    side = ["compare", str(PROFILE), str(PROFILE), "--out", str(tmp_path)]
    plans = ["--plan-before", str(PLANS / "seq_scan.json")]
    assert main([*side, *plans, "--plan-after", str(PLANS / "index_scan.json")]) == 0
    assert "## Query plan" in (tmp_path / "compare.md").read_text()
    assert "plan: shape changed: yes" in capsys.readouterr().out
    assert main([*side, *plans]) == 2


def test_real_plan_with_buffers():
    report = load_plan(PLANS / "buffers.json", LIMIT)
    assert report.blocks_hit > 0
    assert report.blocks_read == 0
