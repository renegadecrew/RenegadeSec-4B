"""The figures of eval/ and README.md come from the stored answers: grading them again must give the same result."""
import gzip
import hashlib
import json
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from metrics import scores09
from prepare_free import check


def load(name):
    return json.loads((ROOT / "eval" / f"{name}.json").read_text(encoding="utf-8"))


HELD = load("held300_adapters")
FREE = load("free_scores")


def test_the_300_questions_are_the_ones_of_the_manifest():
    data = (ROOT / "eval/held300.jsonl.gz").read_bytes()
    manifest = json.loads((ROOT / "src/dataset-manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(data).hexdigest() == manifest["splits"]["held"]["sha256"] == HELD["questions_sha256"]


@pytest.mark.parametrize("run", HELD["scores"])
def test_held300_scores(run):
    with gzip.open(ROOT / "eval/held300.jsonl.gz", "rt", encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    answers = load("held300_answers")[run]
    assert len(answers) in (40, 300)  # one run only has the first 40
    assert scores09(rows[:len(answers)], answers) == HELD["scores"][run]


@pytest.mark.parametrize("group", ["design", "confirm"])
@pytest.mark.parametrize("run", FREE["passed"]["confirm"])
def test_free_scores(group, run):
    rows, answers = load("free_questions")[group], load("free_answers")[group][run]
    assert sum(check(row, answer) for row, answer in zip(rows, answers, strict=True)) == FREE["passed"][group][run]


def test_readme_figures():
    # Each figure has a hidden mark with the run it comes from: `<!-- held300:r16 -->294`
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    marks = re.findall(r"<!-- (held300|design|confirm):(\w+) -->\D{0,4}(\d+)", readme)
    assert len(marks) > 10
    for table, run, figure in marks:
        expected = HELD["scores"][run]["total"]["passed"] if table == "held300" else FREE["passed"][table][run]
        assert int(figure) == expected, (table, run)
