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
     "Citations: none | STIX check: NO ATT&CK ID | Sigma YAML: WARN(Sigma filter excludes what was asked: comsvcs.dll)"),
])
def test_chat_audit_line(ask, query, answer, audit):
    history, shown = ask(query, answer)
    assert shown == audit
    assert history[0] == {"role": "user", "content": query}
    assert history[1]["content"].startswith(answer)


def test_chat_shows_the_correction_under_the_answer(ask):
    history, _ = ask("Map techniques.", "T1110 \u2014 LSASS Memory")
    assert "the correct official ID for *LSASS Memory* is **`T1003.001`**" in history[1]["content"]
