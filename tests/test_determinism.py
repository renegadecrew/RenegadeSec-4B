import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Audits the published answers of the model and prints every verdict
AUDIT = """
import gzip, json, sys
sys.path.insert(0, "app")
from verifiers import BUILTIN_ATTACK, check_records, missing_records, validate_sigma_yaml_blocks, verify_and_annotate_attack_ids

def texts(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, (dict, list)):
        for child in node.values() if isinstance(node, dict) else node:
            yield from texts(child)

query = "lsass, mscash, reg save hklm\\\\sam, dcsync"
for name in ("answers_v10", "ood20", "eval_external_10_bf16"):
    with open(f"eval/{name}.json", encoding="utf-8") as f:
        for text in texts(json.load(f)):
            verdict = [verify_and_annotate_attack_ids(text, query, BUILTIN_ATTACK), validate_sigma_yaml_blocks(text, query)]
            if verdict != [(text, []), []]:
                print(json.dumps(verdict))

with open("eval/held300_answers.json", encoding="utf-8") as f:
    answers = json.load(f)["r32"]
for line, answer in zip(gzip.open("eval/held300.jsonl.gz", "rt", encoding="utf-8"), answers):
    row = json.loads(line)
    print(json.dumps([check_records(answer, row["question"], row["context"]), missing_records(row["question"], row["context"])]))
"""


def audit(hash_seed: str) -> str:
    env = {**os.environ, "PYTHONHASHSEED": hash_seed}
    return subprocess.run([sys.executable, "-c", AUDIT], cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout


def test_same_input_gives_the_same_verdict_in_every_process():
    # Python changes the order of sets between processes, so an unsorted set would change the verdict
    first = audit("0")
    assert len(first.splitlines()) > 310, "The audit found nothing to compare"
    assert all(json.loads(line) for line in first.splitlines())
    assert {audit(seed) for seed in ("1", "2", "3")} == {first}
