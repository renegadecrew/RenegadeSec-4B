"""The chat's `respond` function, offline: the model and the web page are replaced by stand-ins."""
import io
import json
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
def kev_version():
    return "2026.12.22"


@pytest.fixture
def kev_docs():
    return []


@pytest.fixture
def ask(monkeypatch, kev_version, kev_docs):
    """Sends a message with the settings of the page and returns (history, audit line) for a fixed model answer."""
    stubs = {name: MagicMock() for name in ("gradio", "torch", "peft", "transformers")}
    for name, stub in stubs.items():
        monkeypatch.setitem(sys.modules, name, stub)
    monkeypatch.delitem(sys.modules, "renegadesec_chat", raising=False)
    import renegadesec_chat as chat
    load_live_kev = chat.load_live_kev
    monkeypatch.setattr(chat, "load_live_kev", lambda: (kev_docs, kev_version))
    monkeypatch.setattr(chat, "load_attack_stix_map", lambda *args, **kwargs: STIX)
    tokenizer = stubs["transformers"].AutoTokenizer.from_pretrained.return_value
    tokenizer.convert_tokens_to_ids.side_effect = {"<|im_end|>": 1, "<|endoftext|>": 2}.get
    chat.main()
    respond = stubs["gradio"].Button.return_value.click.call_args_list[0].args[0]

    def send(query, answer, records="", mode="Smart 2026 Chat", model="RenegadeSec-4B v1.0 (LoRA)"):
        tokenizer.decode.return_value = answer
        box, history, audit = respond(query, [], records, model, mode, True, 320, 0.0)
        assert box == ""
        return history, audit.split(" | ", 1)[1]

    send.model = stubs["peft"].PeftModel.from_pretrained.return_value
    send.tokenizer = tokenizer
    send.load_live_kev = load_live_kev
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


@pytest.mark.parametrize("entry, version, records", [
    ({}, "2026.12.23", 1),
    ({"requiredAction": None}, "", 0),  # cannot be read: the catalog is not complete
])
def test_a_kev_catalog_read_in_part_has_no_version(ask, monkeypatch, entry, version, records):
    vulnerability = {"cveID": "CVE-2099-0002", "vendorProject": "A", "product": "B", "vulnerabilityName": "C", "dateAdded": "2099-01-01",
                     "dueDate": "2099-01-02", "knownRansomwareCampaignUse": "Known", "requiredAction": "Patch.", **entry}
    body = json.dumps({"catalogVersion": "2026.12.23", "vulnerabilities": [vulnerability]}).encode()
    monkeypatch.setattr("urllib.request.urlopen", lambda *args, **kwargs: io.BytesIO(body))
    docs, loaded = ask.load_live_kev()
    assert loaded == version
    assert sum(doc["id"] == "CVE-2099-0002" for doc in docs) == records


@pytest.mark.parametrize("kev_version", [""])
@pytest.mark.parametrize("mode", ["Smart 2026 Chat", "Strict Records Audit"])
def test_chat_says_when_the_kev_catalog_is_not_loaded(ask, mode):
    history, _ = ask("What is CVE-2099-0001?", "Model answer.", mode=mode)
    assert history[-1]["content"] == (
        "The live CISA KEV catalog could not be loaded, so that identifier could not be checked. "
        "Restart the app with a connection, or paste the advisory into Records."
    )


KEV_RECORD = "- [CVE-2021-42237] Sitecore / XP | added=2022-03-25 | dueDate=2022-04-15 | ransomware=Known"
STRICT = "Strict Records Audit"


def test_chat_answers_from_the_records_with_the_reader_adapter(ask):
    question = "Report the dueDate of CVE-2021-42237."
    history, audit = ask(question, "It is due on 2022-04-15 [CVE-2021-42237].", KEV_RECORD, STRICT)
    assert history[-1]["content"] == (
        f"It is due on 2022-04-15 [CVE-2021-42237].\n\n---\n*Requested records:*\n```text\n{KEV_RECORD}\n```"
    )
    assert audit == "Citations: ['CVE-2021-42237'] | STIX check: NO ATT&CK ID | Records: TERMS FOUND, MEANING NOT CHECKED(CVE-2021-42237)"
    ask.model.set_adapter.assert_called_once_with("reader")
    assert ask.model.generate.call_args.kwargs["eos_token_id"] == [1, 2]


@pytest.mark.parametrize("question, records, mode, model, adapters", [
    ("Is CVE-2021-42237 urgent?", KEV_RECORD, "Smart 2026 Chat", "RenegadeSec-4B v1.0 (LoRA)", ["reader"]),
    ("Is it urgent?", KEV_RECORD, "Smart 2026 Chat", "RenegadeSec-4B v1.0 (LoRA)", ["writer"]),
    ("Is it urgent?", KEV_RECORD, STRICT, "RenegadeSec-4B v1.0 (LoRA)", ["writer"]),
    ("Is it urgent?", "", "Smart 2026 Chat", "RenegadeSec-4B v1.0 (LoRA)", ["writer"]),
    ("Write a Sigma rule for CVE-2021-42237.", KEV_RECORD, "Smart 2026 Chat", "RenegadeSec-4B v1.0 (LoRA)", ["writer"]),
    ("Provide a Sigma rule for CVE-2021-42237.", KEV_RECORD, STRICT, "RenegadeSec-4B v1.0 (LoRA)", ["writer"]),
    ("What does the Sigma rule SIG-0123456789 detect?", "- [SIG-0123456789] Shadow copy | level=high", STRICT, "RenegadeSec-4B v1.0 (LoRA)", ["reader"]),
    ("Extract the MITRE technique ID of LOL-WRITE.", "- [LOL-WRITE] write.exe | mitre=T1218", STRICT, "RenegadeSec-4B v1.0 (LoRA)", ["reader"]),
    ("Is CVE-2021-42237 urgent?", KEV_RECORD, STRICT, "Qwen3.5-4B (Base)", []),
])
def test_chat_chooses_the_adapter(ask, question, records, mode, model, adapters):
    ask(question, "Yes.", records, mode, model)
    assert [call.args[0] for call in ask.model.set_adapter.call_args_list] == adapters
    assert ask.model.disable_adapter.called == (not adapters)


@pytest.mark.parametrize("question, records, mode, strict", [
    ("Is CVE-2021-42237 urgent?", KEV_RECORD, "Smart 2026 Chat", True),
    ("Is it urgent?", KEV_RECORD, "Smart 2026 Chat", True),
    ("Is it urgent?", KEV_RECORD, STRICT, True),
    ("Write a Sigma rule for CVE-2021-42237.", KEV_RECORD, "Smart 2026 Chat", False),
    ("Write a Sigma rule for CVE-2021-42237.", KEV_RECORD, STRICT, True),
    ("What happened here?", "sshd: failed password for root", "Smart 2026 Chat", False),  # a log, not a catalog record
    ("Is it urgent?", "", "Smart 2026 Chat", False),
])
def test_chat_answers_only_from_catalog_records(ask, question, records, mode, strict):
    ask(question, "Yes.", records, mode)
    system = ask.tokenizer.apply_chat_template.call_args.args[0][0]["content"]
    assert system.startswith("You are RenegadeSec-4B v1.0, a strictly grounded") == strict


@pytest.mark.parametrize("question, records, answer", [
    ("Summarize CVE-2020-0001.", KEV_RECORD, "Not present in the supplied records: CVE-2020-0001. Verify the ID or add its record."),
    ("Summarize CVE-2020-0001.", "", "No records were supplied or found, so there is nothing to answer from."),
])
@pytest.mark.parametrize("mode", [STRICT, "Smart 2026 Chat"])
def test_model_is_not_asked_about_a_missing_record(ask, question, records, answer, mode):
    if mode != STRICT and not records:
        answer = REFUSAL
    history, _ = ask(question, "Model answer.", records, mode)
    assert history[-1]["content"] == answer
    ask.model.generate.assert_not_called()


@pytest.mark.parametrize("kev_docs", [[{"id": "CVE-2025-53770", "aliases": ["toolshell"], "text": "- [CVE-2025-53770] ToolShell | SharePoint RCE"}]])
@pytest.mark.parametrize("question, strict", [
    ("What is ToolShell?", True),
    ("Is T1190 the technique of ToolShell?", False),  # the app found the record by its name, and T1190 is not a record
])
def test_chat_does_not_refuse_an_id_that_the_retrieved_record_does_not_have(ask, question, strict):
    history, _ = ask(question, "Model answer.")
    assert history[-1]["content"].startswith("Model answer.")
    system = ask.tokenizer.apply_chat_template.call_args.args[0][0]["content"]
    assert system.startswith("You are RenegadeSec-4B v1.0, a strictly grounded") == strict


@pytest.mark.parametrize("kev_docs", [[{"id": "CVE-2025-53770", "aliases": ["toolshell"], "text": "- [CVE-2025-53770] ToolShell | SharePoint RCE"}]])
def test_a_retrieved_record_does_not_replace_the_requested_one(ask):
    history, _ = ask("Explain ELK-CEA79DF1AC for ToolShell.", "Model answer.")
    assert history[-1]["content"].startswith("Not present in the supplied records: ELK-CEA79DF1AC.")
    ask.model.generate.assert_not_called()


def test_chat_shows_a_record_with_a_fence_as_text(ask):
    record = KEV_RECORD + "\n```\n# not a title"
    history, _ = ask("Summarize CVE-2021-42237.", "Sitecore XP.", record)
    assert history[-1]["content"].endswith(f"*Requested records:*\n````text\n{record}\n````")
