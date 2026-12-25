"""The figures of eval/ and README.md come from the stored answers: grading them again must give the same result."""
import gzip
import hashlib
import json
import pathlib
import re
import sys
from unittest.mock import MagicMock

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "app")]

from metrics import scores09
from prepare_free import check
from verifiers import check_records, earliest_due, missing_records


def load(name):
    return json.loads((ROOT / "eval" / f"{name}.json").read_text(encoding="utf-8"))


HELD = load("held300_adapters")
FREE = load("free_scores")
CHECKS = load("rule_checks")
QUESTIONS = load("free_questions")
with gzip.open(ROOT / "eval/held300.jsonl.gz", "rt", encoding="utf-8") as f:
    ROWS = [json.loads(line) for line in f]


def passed(row, answer):
    return check(row, answer) if "type" in row else scores09([row], [answer])["total"]["passed"] == 1


def warned(row, answer):
    return bool(check_records(answer, row["question"], row["context"])[1])


def there(row):
    return not missing_records(row["question"], row["context"])


@pytest.fixture
def chat(monkeypatch):
    for name in ("gradio", "torch", "peft", "transformers"):
        monkeypatch.setitem(sys.modules, name, MagicMock())
    monkeypatch.delitem(sys.modules, "renegadesec_chat", raising=False)
    import renegadesec_chat
    yield renegadesec_chat
    sys.modules.pop("renegadesec_chat", None)


def test_the_300_questions_are_the_ones_of_the_manifest():
    data = (ROOT / "eval/held300.jsonl.gz").read_bytes()
    manifest = json.loads((ROOT / "src/dataset-manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(data).hexdigest() == manifest["splits"]["held"]["sha256"] == HELD["questions_sha256"]


@pytest.mark.parametrize("run", HELD["scores"])
def test_held300_scores(run):
    answers = load("held300_answers")[run]
    assert len(answers) in (40, 300)  # one run only has the first 40
    assert scores09(ROWS[:len(answers)], answers) == HELD["scores"][run]


@pytest.mark.parametrize("group", ["design", "confirm"])
@pytest.mark.parametrize("run", FREE["passed"]["confirm"])
def test_free_scores(group, run):
    rows, answers = QUESTIONS[group], load("free_answers")[group][run]
    assert sum(check(row, answer) for row, answer in zip(rows, answers, strict=True)) == FREE["passed"][group][run]


@pytest.mark.parametrize("group", ["held300", "design", "confirm"])
def test_the_app_row_has_the_answers_that_the_app_would_give(chat, group):
    # The rows of the app join stored answers, so they must follow its own code: rules first, then the adapter it chooses
    runs = load("held300_answers") if group == "held300" else load("free_answers")[group]
    reader, writer = ("r16_app", "r32_app") if group == "held300" else ("r16", "r32")
    for n, row in enumerate(ROWS if group == "held300" else QUESTIONS[group]):
        question, records = row["question"], row["context"]
        assert not chat.wants_new_text(question, records)  # so both modes use the strict prompt
        if missing := missing_records(question, records):
            expected = f"Not present in the supplied records: {', '.join(missing)}. Verify the ID or add its record."
        else:
            expected = runs[reader if chat.choose_adapter(question, records) == "reader" else writer][n]
        assert runs["app"][n] == expected


def test_counts_of_the_rules():
    held, free = load("held300_answers"), load("free_answers")
    wrong = [(r, a) for r, a in zip(ROWS, held["r32_app"], strict=True) if there(r) and not passed(r, a)]
    assert CHECKS["r32_app_wrong_answers"] == {"compared_with_the_records": len(wrong), "warned": sum(warned(r, a) for r, a in wrong)}
    app = [(r, a) for group, rows in QUESTIONS.items() for r, a in zip(rows, free[group]["app"], strict=True)]
    assert CHECKS["free_right_answers_of_the_app_with_a_warning"] == sum(there(r) and passed(r, a) and warned(r, a) for r, a in app)
    due = [(r, a) for r, a in app if r["type"] == "compare"]
    assert CHECKS["earliest_due"] == {
        "questions": len(due),
        "app": sum(passed(r, a) for r, a in due),
        "rule": sum(earliest_due(r["context"], r["question"]) == f"{r['facts'][0]} ({r['first_id']})" for r, _ in due),
    }
    assert CHECKS["dataset"]["false_warnings"] == CHECKS["dataset"]["rejected_by_mistake"] == CHECKS["sigmahq"]["with_the_dll_note"] == 0


def test_counts_of_the_second_opinion(chat):
    held, free, scores = load("held300_answers"), load("free_answers"), load("second_opinion")["probabilities"]
    for group in ("held300", "design", "confirm"):
        rows, answers = (ROWS, held["app"]) if group == "held300" else (QUESTIONS[group], free[group]["app"])
        reader, writer = list(scores[group].values())[:2]
        chosen = [reader[n] if chat.choose_adapter(r["question"], r["context"]) == "reader" else writer[n] for n, r in enumerate(rows)]
        missed = [p for r, a, p in zip(rows, answers, chosen, strict=True) if there(r) and not passed(r, a) and not warned(r, a)]
        assert CHECKS["second_opinion"][group] == [len(missed), sum(p < 0.5 for p in missed)]


@pytest.mark.parametrize("answer, right", [
    ("That value is not included in the supplied records.", True),
    ("Ese valor no aparece en los registros.", True),
    ("The CVSS score is missing. The due date is 2021-11-17.", True),
    ("As for the CVSS score, it is not listed.", True),
    ("The CVSS score is high. No ransomware field is listed.", False),
    ("The CVSS score is high, but no ransomware field is listed.", False),
    ("La puntuación CVSS es alta, pero no aparece el campo de ransomware.", False),
    ("La puntuación CVSS es alta. El campo de ransomware no aparece; falta.", False),
    ("The ransomware field is not listed.", False),
    ("No aparece el campo de ransomware, así que no se puede confirmar con esa información.", False),
    ("The CVSS score is not listed, but it is 9.8.", False),
])
def test_missing_field_is_the_one_of_the_question(answer, right):
    assert check(QUESTIONS["design"][5], answer) == right


def test_readme_figures():
    # Each figure has a hidden mark with the run or the count it comes from: `<!-- held300:r16 -->294`
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    marks = re.findall(r"<!-- (held300|design|confirm|check):([\w.]+) -->\D{0,4}([\d,]*\d)(?: \(([\d.]+)%\))?", readme)
    assert len(marks) == readme.count("<!-- ") > 20
    for table, run, figure, percent in marks:
        if table == "check":
            expected = CHECKS
            for key in run.split("."):
                expected = expected[key]
        else:
            expected = HELD["scores"][run]["total"]["passed"] if table == "held300" else FREE["passed"][table][run]
        assert int(figure.replace(",", "")) == expected, (table, run)
        assert not percent or percent == f"{expected / 3:.1f}"
    speed = load("speed")
    default, fast = speed["runs"]["default"], speed["runs"]["flash-linear-attention"]
    assert f"{speed['answers']} questions about records took {default['seconds_per_answer']} seconds" in readme
    assert f"lowered it to {fast['seconds_per_answer']}" in readme
    assert f"in {speed['answers'] - fast['answers_equal_to_default']} of the {speed['answers']} answers" in readme
    app, base = (sum(FREE["passed"][group][run] for group in QUESTIONS) for run in ("app", "base"))
    assert f"(`{app}` against `{base}` of 128)" in readme
    known, seen = ([sum(CHECKS["second_opinion"][g][n] for g in groups) for n in (1, 0)] for groups in (("held300", "design"), ("confirm",)))
    assert f"it finds {known[0]} of {known[1]} in the 300 questions and the `design` set, but only {seen[0]} of {seen[1]} in the `confirm` set" in readme
    refusals = len(CHECKS["right_refusals_that_the_grader_fails"]["rows"])
    assert f"it fails {refusals} correct refusals" in readme
    assert f"it would get `{HELD['scores']['r32']['total']['passed'] + refusals}/300`" in readme
