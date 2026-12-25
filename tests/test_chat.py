"""The chat's `respond` function, offline: the model and the web page are replaced by stand-ins."""
import pathlib
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "app"))

from verifiers import BUILTIN_ATTACK

STIX = {**BUILTIN_ATTACK, "T1021.004": ("SSH", "lateral-movement"), "T1110": ("Brute Force", "credential-access")}
RULE = """```yaml
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: MiniDump
  filter_main:
    CommandLine|contains: comsvcs.dll
  condition: selection and not filter_main
```"""


CORRECTION = (
    "\n\n---\n**Deterministic MITRE ATT&CK STIX verifier:**\n- **Verified STIX correction:** "
    "`T1110` is officially *Brute Force* (`credential-access`); "
    "the correct official ID for *LSASS Memory* is **`T1003.001`** (`credential-access`)."
)


@pytest.fixture
def ask(monkeypatch):
    """Sends a message with the settings of the page and returns (history, audit line) for a fixed model answer."""
    stubs = {name: MagicMock() for name in ("gradio", "torch", "peft", "transformers")}
    for name, stub in stubs.items():
        monkeypatch.setitem(sys.modules, name, stub)
    monkeypatch.delitem(sys.modules, "renegadesec_chat", raising=False)
    import renegadesec_chat as chat
    monkeypatch.setattr(chat, "load_live_kev", lambda: [])
    monkeypatch.setattr(chat, "load_attack_stix_map", lambda *args, **kwargs: STIX)
    chat.main()
    respond = stubs["gradio"].Button.return_value.click.call_args_list[0].args[0]
    tokenizer = stubs["transformers"].AutoTokenizer.from_pretrained.return_value

    def send(query, answer):
        tokenizer.decode.return_value = answer
        box, history, audit = respond(query, [], "", "RenegadeSec-4B v1.0 (LoRA)", "Smart 2026 Chat", True, 320, 0.0)
        assert box == ""
        return history, audit.split(" | ", 1)[1]

    yield send
    sys.modules.pop("renegadesec_chat", None)


@pytest.mark.parametrize("query, answer, audit", [
    ("Map techniques.", "T1110 \u2014 LSASS Memory. T1021.004 too.",
     "Citations: none | STIX check: CORRECTED(Mismatch: T1110 (Brute Force) -> corrected to T1003.001 (LSASS Memory)), "
     "UNVERIFIED(T1021.004 is officially SSH)"),
    ("Map techniques.", "[T1003.001] LSASS Memory", "Citations: ['T1003.001'] | STIX check: OK"),
    ("Hello", "Hi.", "Citations: none | STIX check: NO ATT&CK ID"),
    ("Detect comsvcs.dll", RULE,
     "Citations: none | STIX check: NO ATT&CK ID | Sigma YAML: STRUCTURE OK (filter discards command lines with: comsvcs.dll)"),
])
def test_chat_audit_line(ask, query, answer, audit):
    history, shown = ask(query, answer)
    assert shown == audit
    note = CORRECTION if "CORRECTED" in audit else ""
    assert history == [{"role": "user", "content": query}, {"role": "assistant", "content": answer + note}]


@pytest.mark.parametrize("answer, shown, sigma", [
    ("```yaml\ntitle: T1110 \u2014 LSASS Memory\nlogsou", "```yaml\ntitle: T1110 \u2014 LSASS Memory\nlogsou\n```",
     " | Sigma YAML: WARN(the answer ends inside the code block, so the rule may be incomplete)"),
    ("```\nT1110 \u2014 LSASS Memory\n```", "```\nT1110 \u2014 LSASS Memory\n```", ""),
    # The block is closed: the third fence is only text of the command
    ("T1110 \u2014 LSASS Memory\n```powershell\nWrite-Output '```'\n```", "T1110 \u2014 LSASS Memory\n```powershell\nWrite-Output '```'\n```", ""),
    ("````\nT1110 \u2014 LSASS Memory\n```", "````\nT1110 \u2014 LSASS Memory\n```\n````", ""),
    # A fence followed by text does not close the block
    ("```\nT1110 \u2014 LSASS Memory\n```not-a-close\n```", "```\nT1110 \u2014 LSASS Memory\n```not-a-close\n```", ""),
    # The end of a quote closes its block: another fence would open a new one
    ("> ```yaml\n> T1110 \u2014 LSASS Memory", "> ```yaml\n> T1110 \u2014 LSASS Memory", ""),
])
def test_chat_correction_is_shown_outside_a_cut_code_block(ask, answer, shown, sigma):
    history, audit = ask("Map techniques.", answer)
    assert history[-1]["content"] == shown + CORRECTION
    assert audit == (
        "Citations: none | STIX check: CORRECTED(Mismatch: T1110 (Brute Force) -> corrected to T1003.001 (LSASS Memory))" + sigma
    )


REFUSAL = (
    "No verified match was found in the loaded live CISA KEV / official catalogs for that identifier, so no vendor, CVSS, "
    "or patched version will be fabricated. Paste the advisory into Records to analyze it."
)


@pytest.mark.parametrize("query, answered", [
    ("What is PHP2Shell?", False),
    ("Explain PrintNightmare2021", False),
    ("Explain GhostCat", True),  # nothing before "ghost": not read as a codename
    ("Explain shells", True),
    ("Write a detection for PHP2Shell in Sigma", True),
    ("Extrae los ID de PHP2Shell seg\u00fan MITRE", True),
    ("Extract the PHP2Shell techniques from MITRE", True),
    ("Mapea PHP2Shell a CWE", True),
    ("Map PHP2Shell to a CWE", True),
    ("Map\nPHP2Shell to a CWE", True),
    ("Map PHP2Shell\nCWE", False),  # the object is on another line
    ("CWE: map PHP2Shell", False),
    # Took minutes when the verb and its object were one expression
    ("PHP2Shell map " + " " * 200_000 + ".", False),
    ("PHP2Shell " + "map " * 50_000 + ".", False),
], ids=lambda v: v[:40] if isinstance(v, str) else None)
def test_chat_does_not_invent_an_unknown_codename(ask, query, answered):
    history, _ = ask(query, "Model answer.")
    assert history == [{"role": "user", "content": query}, {"role": "assistant", "content": "Model answer." if answered else REFUSAL}]
