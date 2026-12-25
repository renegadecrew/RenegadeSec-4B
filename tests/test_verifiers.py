import base64
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "app"))

from verifiers import (
    check_records,
    earliest_due,
    missing_records,
    records_badge,
    requested_ids,
    split_records,
    BUILTIN_ATTACK,
    load_attack_stix_map,
    safe_decode_ps_enc,
    sigma_badge,
    stix_badge,
    suggest_attack_candidates,
    validate_sigma_yaml_blocks,
    verify_and_annotate_attack_ids,
)


def test_attack_stix_catches_lsass_sibling_mismatch():
    # Exact failure mode observed on 4B closed-book: T1003.002 or T1003.005 instead of T1003.001 for LSASS Memory
    bad_ans = "**T1003.002 — OS Credential Dumping: LSASS Memory** (tácticas: `credential-access`)."
    q = 'The attacker abused rundll32.exe with comsvcs.dll MiniDump (#24) to dump lsass.exe process memory.'
    annotated, warns = verify_and_annotate_attack_ids(bad_ans, q, BUILTIN_ATTACK)
    assert warns, "Expected verifier to flag T1003.002 mismatch for LSASS"
    assert "T1003.001" in annotated
    assert "Security Account Manager" in annotated


def test_attack_stix_passes_exact_lsass_id():
    good_ans = "**T1003.001 — OS Credential Dumping: LSASS Memory** (tactic: `credential-access`)."
    q = "Dump lsass.exe with comsvcs.dll MiniDump"
    annotated, warns = verify_and_annotate_attack_ids(good_ans, q, BUILTIN_ATTACK)
    assert warns == []
    assert annotated == good_ans


def test_attack_pre_enrichment_candidates():
    q = "Extrae los IDs de MITRE ATT&CK: rundll32.exe con comsvcs.dll MiniDump sobre lsass.exe"
    cands = suggest_attack_candidates(q, BUILTIN_ATTACK)
    joined = "\n".join(cands)
    assert "[T1003.001]" in joined
    assert "[T1218.011]" in joined


def test_sigma_yaml_strict_rejects_duplicate_keys():
    dup_yaml = """```yaml
title: Duplicate Key Rule
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'comsvcs.dll'
    CommandLine|contains: 'MiniDump'
  condition: selection
```"""
    res = validate_sigma_yaml_blocks(dup_yaml)
    assert len(res) == 1
    assert res[0][0] is False
    assert "Duplicate YAML key" in res[0][1]


def test_sigma_yaml_strict_accepts_valid_rule():
    good_yaml = """```yaml
title: LSASS Memory Dump via rundll32.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName: rundll32.exe
    CommandLine|contains|all:
      - comsvcs.dll
      - MiniDump
  condition: selection
falsepositives:
  - Legitimate crash diagnostics
level: high
```"""
    res = validate_sigma_yaml_blocks(good_yaml)
    assert res == [(True, "STRICT_YAML_OK")]


def test_safe_offline_base64_utf16le_decoder():
    b64 = base64.b64encode("Write-Host 'SOC_TEST_OK'".encode("utf-16le")).decode()
    hits = safe_decode_ps_enc(f"powershell.exe -nop -enc {b64}")
    assert len(hits) == 1
    assert hits[0][1] == "UTF-16LE"
    assert hits[0][2] == "Write-Host 'SOC_TEST_OK'"


@pytest.mark.parametrize("bad_ans", [
    "T1003.005 - LSASS Memory. The attacker steals credentials.",
    "T1003.002 - LSASS Memory. Alert the security team.",
])
def test_attack_mismatch_not_hidden_by_common_words(bad_ans):
    annotated, warns = verify_and_annotate_attack_ids(bad_ans, "comsvcs.dll MiniDump on lsass.exe", BUILTIN_ATTACK)
    assert warns
    assert "T1003.001" in annotated


@pytest.mark.parametrize("query, ans", [
    ("dump lsass and reg save hklm\\sam", "T1003.002 (SAM): alert the security team."),
    ("lsass and mscash", "T1003.005: cached credentials (DCC2)."),
])
def test_attack_id_supported_by_the_question_is_not_corrected(query, ans):
    assert verify_and_annotate_attack_ids(ans, query, BUILTIN_ATTACK) == (ans, [])


@pytest.mark.parametrize("query, ans", [
    ("comsvcs.dll MiniDump on lsass.exe", "T1003.005 \u2014 LSASS Memory. Reference ID: T1003.001."),
    ("lsass and mscash", "T1003.005 - OS Credential Dumping: LSASS Memory"),
])
def test_attack_wrong_label_is_corrected_even_if_both_ids_are_expected(query, ans):
    _, warns = verify_and_annotate_attack_ids(ans, query, BUILTIN_ATTACK)
    assert warns == ["Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory) (offline fallback list)"]


def test_attack_scattered_words_are_not_the_official_name():
    ans = "T1003.005 steals credentials from lsass with minidump. Cached copies stay in the domain store."
    _, warns = verify_and_annotate_attack_ids(ans, "comsvcs.dll MiniDump on lsass.exe", BUILTIN_ATTACK)
    assert warns == ["Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory) (offline fallback list)"]


@pytest.mark.parametrize("ans", [
    "- T1003.001 LSASS Memory\n- T1003.002 SAM hive",
    "SAM (T1003.002)\nLSASS Memory (T1003.001)",
    "SAM: T1003.002, LSASS Memory: T1003.001",
])
def test_attack_two_correct_siblings_are_not_corrected(ans):
    assert verify_and_annotate_attack_ids(ans, "lsass dump and SAM hive", BUILTIN_ATTACK) == (ans, [])


def test_attack_official_name_on_another_line_is_accepted():
    ans = "ID: T1003.002\nName: Security Account Manager"
    assert verify_and_annotate_attack_ids(ans, "lsass dump, then SAM", BUILTIN_ATTACK) == (ans, [])


def test_attack_offline_fallback_never_claims_real_id_is_fake():
    ans = "Brute force maps to T1110."
    annotated, warns = verify_and_annotate_attack_ids(ans, "ssh brute force", BUILTIN_ATTACK)
    assert annotated == ans
    assert "Unverified" in warns[0]


def test_attack_full_map_still_flags_unknown_id():
    full = {**BUILTIN_ATTACK, "T1110": ("Brute Force", "credential-access")}
    _, warns = verify_and_annotate_attack_ids("Maps to T9999.", "x", full)
    assert warns == ["Unknown ATT&CK ID T9999"]


@pytest.mark.parametrize("tail, expected", [
    ("", "Sigma 'detection' has no 'condition'"),
    ('  condition: " "\n', "Sigma 'detection' has no 'condition'"),
    ('  condition: [selection, " "]\n', "Sigma 'detection' has no 'condition'"),
    ("  condition: selection_x\n", "Sigma condition uses undefined selection(s): selection_x"),
    ("  condition: 1 of selection* and not filter\n", "Sigma condition uses undefined selection(s): filter"),
    ("  condition: [selection, missing]\n", "Sigma condition uses undefined selection(s): missing"),
])
def test_sigma_condition_is_checked(tail, expected):
    rule = "title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: a\n" + tail
    assert validate_sigma_yaml_blocks(f"```yaml\n{rule}```") == [(False, expected)]


def test_sigma_condition_accepts_wildcards_and_them():
    rule = "title: x\nlogsource:\n  product: windows\ndetection:\n  sel_a:\n    Image: a\n  sel_b:\n    Image: b\n  condition: "
    for cond in ("all of sel_*", "1 of them", "sel_a and not sel_b", "[sel_a, sel_b]"):
        assert validate_sigma_yaml_blocks(f"```yaml\n{rule}{cond}\n```") == [(True, "STRICT_YAML_OK")]


@pytest.mark.parametrize("flag", ["-e", "-ec", "-en", "-enco", "-encoded", "-EncodedCommand", "/enc"])
def test_decoder_accepts_every_powershell_flag_form(flag):
    b64 = base64.b64encode("whoami /all".encode("utf-16le")).decode()
    assert [h[2] for h in safe_decode_ps_enc(f"powershell.exe -nop {flag} {b64}")] == ["whoami /all"]


def test_decoder_ignores_flag_inside_a_word():
    assert safe_decode_ps_enc("install some-e QUJDREVGR0hJSktMTU5P") == []


# Small extract of the official catalog, with techniques the built-in list does not have
STIX = {
    **BUILTIN_ATTACK,
    "T1021.004": ("SSH", "lateral-movement"),
    "T1110": ("Brute Force", "credential-access"),
    "T1110.001": ("Password Guessing", "credential-access"),
    "T1543.002": ("Systemd Service", "persistence"),
    "T1583.005": ("Botnet", "resource-development"),
    "T1584.005": ("Botnet", "resource-development"),
}


@pytest.mark.parametrize("ans, cited, real", [
    # Real answers of the model without the STIX hint
    ("**T1558.002 \u2014 OS Credential Dumping: LSASS Memory** (T\u00e1ctica: `Credential Access`).", "T1558.002", "T1003.001 (LSASS Memory)"),
    ("**T1558.003 \u2014 OS Credential Dumping: Security Account Manager**", "T1558.003", "T1003.002 (Security Account Manager)"),
    ("**T1003.001 \u2014 OS Credential Dumping: NTDS**", "T1003.001", "T1003.003 (NTDS)"),
    ("**T1552.003 \u2014 DCSync** (Tactic: `Credential Access`).", "T1552.003", "T1003.006 (DCSync)"),
    ("**T1558.003 \u2014 AS-REP Roasting**", "T1558.003", "T1558.004 (AS-REP Roasting)"),
    ("**T1543.002 \u2014 Scheduled Task** (Tactic: `Persistence`).", "T1543.002", "T1053.005 (Scheduled Task)"),
    # Other ways to write the pair
    ("LSASS Memory (T1003.005). Referencia: T1003.001.", "T1003.005", "T1003.001 (LSASS Memory)"),
    ("T1003.005, LSASS Memory. Reference ID: T1003.001.", "T1003.005", "T1003.001 (LSASS Memory)"),
    ("| T1110 | DCSync |", "T1110", "T1003.006 (DCSync)"),
    ("T1110 \u2014 Botnet", "T1110", "T1583.005/T1584.005 (Botnet)"),
])
def test_attack_id_next_to_another_official_name_is_corrected(ans, cited, real):
    annotated, warns = verify_and_annotate_attack_ids(ans, "", STIX)
    known = f" ({STIX[cited][0]})" if cited in STIX else ""
    real_id, name = real[:-1].split(" (")
    tactic = STIX[real_id.split("/")[0]][1]
    is_a = f"is officially *{STIX[cited][0]}* (`{STIX[cited][1]}`)" if known else f"is not *{name}*"
    assert warns == [f"Mismatch: {cited}{known} -> corrected to {real}"]
    assert annotated == (
        f"{ans}\n\n---\n**Deterministic MITRE ATT&CK STIX verifier:**\n"
        f"- **Verified STIX correction:** `{cited}` {is_a}; the correct official ID for *{name}* is **`{real_id}`** (`{tactic}`)."
    )


@pytest.mark.parametrize("query, ans", [
    ("lsass and mscash", "T1003.005 (OS Credential Dumping: MS-CASH)"),
    ("lsass and mscash", "LSASS Memory: T1003.001 \u2014 Cached Domain Credentials: T1003.005"),
    ("lsass and mscash", "T1003.001 LSASS Memory \u2014 T1003.005 Cached Domain Credentials"),
    ("lsass", "T1003.002 \u2014 Security **Account** Manager"),
    ("lsass", "T1003.002, LSASS Memory (T1003.001)"),
    ("lsass", "T1003.001 and T1003.002: LSASS Memory and Security Account Manager."),
    ("lsass", "Security Account Manager and LSASS Memory: T1003.002 and T1003.001"),
    ("lsass and reg save hklm\\sam", "SAM: T1003.002 \u2014 LSASS Memory: T1003.001"),
    ("", "T1003.005 \u2014 OS Credential Dumping"),
    # A file is not the technique of the same name
    ("lsass", "T1003.001 (rundll32.exe comsvcs.dll MiniDump)"),
    ("lsass", "**T1003.001** \u2014 `rundll32.exe` loads comsvcs.dll"),
    ("", "T1021.004 (mshta.exe parent)"),
    # Lists where some names are not the official ones
    ("", "T1003.003 y T1003.002: NTDS y SAM"),
    ("", "SAM, DCSync: T1003.002, T1003.006"),
    ("", "T1218.011, T1003.001 (Rundll32, LSASS dump)"),
    ("ntds.dit", "T1003.003, T1003.006: ntds.dit, DCSync"),
    ("", "T1003.001 and T1003.003: LSASS Memory dump and ntds.dit copy"),
    ("", "T1003.001 and T1021.004: LSASS Memory (dump) and PS"),
    # The parent technique is named first
    ("lsass", "| T1003.001 | OS Credential Dumping | LSASS Memory |"),
    ("lsass and mscash", "OS Credential Dumping: T1003.005 \u2014 LSASS Memory: T1003.001"),
    ("", "| OS Credential Dumping | T1003.003 | NTDS | \u2014 T1003.002 \u2014 SAM"),
    ("", "T1053.005 \u2014 Scheduled Task \u2014 Scheduled Task: T1053.005 \u2014 Scheduled Task (T1053.005) \u2014 Mshta: T1218.005"),
    ("", "T1110 \u2014 LSASS Memory access with guessed passwords"),
    ("", "T1110 \u2014 Password Guessing"),
    ("", "T1110.001 \u2014 Brute Force: SSH"),
    ("", "T1110 is often followed by DCSync"),
    ("", "T1059.001 \u2260 DCSync"),
    ("", "T1059.001 != DCSync"),
])
def test_attack_correct_or_uncertain_pair_is_not_corrected(query, ans):
    assert verify_and_annotate_attack_ids(ans, query, STIX) == (ans, [])


@pytest.mark.parametrize("attack_map, note, source", [
    (BUILTIN_ATTACK, " (offline fallback list)", "Correction from the local ATT&CK list"),
    (STIX, "", "Verified STIX correction"),
])
@pytest.mark.parametrize("ans, query, cited, is_a", [
    ("T9999 \u2014 LSASS Memory", "", "T9999", "is not *LSASS Memory*"),
    ("T1003.005 \u2014 LSASS Memory", "", "T1003.005 (Cached Domain Credentials)", "is officially *Cached Domain Credentials* (`credential-access`)"),
    ("Use T1003.005.", "lsass", "T1003.005 (Cached Domain Credentials)", "is officially *Cached Domain Credentials* (`credential-access`)"),
])
def test_attack_correction_names_its_source(ans, query, cited, is_a, attack_map, note, source):
    assert verify_and_annotate_attack_ids(ans, query, attack_map) == (
        f"{ans}\n\n---\n**Deterministic MITRE ATT&CK STIX verifier:**\n- **{source}:** `{cited.split(' ')[0]}` {is_a}; "
        "the correct official ID for *LSASS Memory* is **`T1003.001`** (`credential-access`).",
        [f"Mismatch: {cited} -> corrected to T1003.001 (LSASS Memory){note}"],
    )


def test_attack_look_alike_letters_do_not_break_the_check():
    # Ignoring case, the regular expression accepts a dotless i, but the catalog has no such name
    stix = {**STIX, "T1566": ("Phishing", "initial-access")}
    for ans in ("T1566 \u2014 Ph\u0131shing", "T1110 \u2014 Ph\u0131shing"):
        assert verify_and_annotate_attack_ids(ans, "", stix) == (ans, [])


def test_attack_every_official_pair_is_accepted():
    for tid, (name, _) in STIX.items():
        for ans in (f"{tid} \u2014 {name}", f"{name} ({tid})", f"| {tid} | {name} |"):
            assert verify_and_annotate_attack_ids(ans, "", STIX) == (ans, [])


def test_attack_long_separator_is_checked():
    # With quadratic backtracking this input takes minutes and the CI job times out
    without_parent = {k: v for k, v in BUILTIN_ATTACK.items() if k != "T1003"}
    _, warns = verify_and_annotate_attack_ids("T1003.002 " + "-" * 100000 + "x", "lsass", without_parent)
    assert warns == ["Mismatch: T1003.002 (Security Account Manager) -> corrected to T1003.001 (LSASS Memory) (offline fallback list)"]


@pytest.mark.parametrize("query, ans", [
    ("lsass and mscash", "T1003.005 (LSASS Memory dump)"),
    ("lsass", "T1003.005 - LSASS Memory technique. See T1003.001."),
    ("comsvcs.dll MiniDump on lsass.exe", "Use T1003.005 \u2014 LSASS Memory (T1003.001)."),
    ("lsass", "T1003.005 \u2014 Cached Domain Credentials, T1003.005 \u2014 LSASS Memory"),
    ("lsass", "T1003.005 \u2014 OS Credential Dumping (LSASS Memory technique). See T1003.001."),
    ("lsass and ntds.dit", "NTDS: T1003.003, T1003.005 \u2014 LSASS Memory"),
    ("", "NTDS technique: T1003.003, T1003.005 \u2014 LSASS Memory"),
    ("lsass and mscash", "T1003.005 \u2014 OS Credential Dumping LSASS Memory technique. See T1003.001."),
    ("lsass and mscash", "OS Credential Dumping: T1003.005 \u2014 LSASS Memory technique. See T1003.001."),
    ("lsass", "| T1003.005 | OS Credential Dumping | LSASS Memory |"),
    ("", "OS Credential Dumping (NTDS): T1003.003 and T1003.005 (LSASS Memory)"),
    ("", "T1003.006 \u2014 DCSync and NTDS: T1003.003 and T1003.005: LSASS Memory"),
    ("", "T1003.003 and T1003.005: NTDS and LSASS Memory"),
    ("", "LSASS Memory and NTDS: T1003.005 and T1003.003"),
    ("", "By an admin, NTDS: T1003.003, T1003.005 \u2014 LSASS Memory, T1218.005 \u2014 Mshta"),
    ("", "Mshta: T1218.005 \u2014 LSASS Memory: T1003.005"),
    ("", "T1003.005 (t\u00e9cnica LSASS Memory)"),
])
def test_attack_sibling_pair_inside_a_sentence_is_corrected(query, ans):
    _, warns = verify_and_annotate_attack_ids(ans, query, STIX)
    assert warns == ["Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory)"]


@pytest.mark.parametrize("ans", [
    "T1003.001 and T1003.003: NTDS and LSASS Memory",
    "NTDS and LSASS Memory: T1003.001 and T1003.003",
])
def test_attack_swapped_list_is_corrected(ans):
    _, warns = verify_and_annotate_attack_ids(ans, "", STIX)
    assert warns == [
        "Mismatch: T1003.001 (LSASS Memory) -> corrected to T1003.003 (NTDS)",
        "Mismatch: T1003.003 (NTDS) -> corrected to T1003.001 (LSASS Memory)",
    ]


@pytest.mark.parametrize("second", ["LSASS Memory", "OS Credential Dumping (LSASS Memory)", "OS Credential Dumping | LSASS Memory |"])
def test_attack_every_wrong_name_of_an_id_is_corrected(second):
    _, warns = verify_and_annotate_attack_ids(f"T1003.005 \u2014 DCSync\nT1003.005 \u2014 {second}", "", STIX)
    assert warns == [
        "Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.006 (DCSync)",
        "Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory)",
    ]


@pytest.mark.parametrize("query, tid", [
    ("Exact ATT&CK ID for AS-REP roasting?", "T1558.004"),
    ("ASREPRoasting", "T1558.004"),
    ("AS-REP-roast", "T1558.004"),
    ("Mapea Kerberoasting a ATT&CK", "T1558.003"),
    ("a kerberoasted account", "T1558.003"),
])
def test_attack_hint_recognises_roasting_forms(query, tid):
    name, tactic = BUILTIN_ATTACK[tid]
    assert suggest_attack_candidates(query, BUILTIN_ATTACK) == [f"- [{tid}] {name} | tactics={tactic}"]


def test_attack_hint_ignores_similar_words():
    assert suggest_attack_candidates("coffee roasting report", BUILTIN_ATTACK) == []


FILTER_RULE = """```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: MiniDump
  selection_b:
    Image|endswith: dump.exe
  filter_main:
    {field}:
    - {value}
    - backup.dll
  filter_b:
    CommandLine|contains: benign_marker
  condition: {condition}
```"""


def filter_rule(condition, field="CommandLine|contains", value="comsvcs.dll"):
    return FILTER_RULE.format(condition=condition, field=field, value=value)


@pytest.mark.parametrize("condition", [
    "selection and not filter_main",
    "selection and not 1 of filter_*",
    "selection and not (filter_main or filter_b)",
    "not filter_main and selection",
    "(selection or selection_b) and not filter_main",
    "(selection and not filter_main) or (selection_b and not filter_main)",
    "[selection and not filter_main, selection_b and not 1 of filter_*]",
])
def test_sigma_filter_that_discards_text_of_the_question_is_reported(condition):
    assert validate_sigma_yaml_blocks(filter_rule(condition), "Detect the LSASS dump with comsvcs.dll") == [
        (True, "filter discards command lines with: comsvcs.dll")
    ]


@pytest.mark.parametrize("condition", [
    "selection and filter_main",
    "selection or not filter_main",
    "selection_b or (selection and not filter_main)",
    "[selection, selection and not filter_main]",
    "selection and not (filter_main and filter_b)",
    "selection and not all of filter_*",
    "selection and not not filter_main",
])
def test_sigma_rule_that_can_still_match_has_no_note(condition):
    assert validate_sigma_yaml_blocks(filter_rule(condition), "Detect the LSASS dump with comsvcs.dll") == [(True, "STRICT_YAML_OK")]


@pytest.mark.parametrize("field, value", [
    ("CommandLine|contains|all", "comsvcs.dll"),
    ("CommandLine|contains", "comsvcs.dll benign_marker"),
    ("CommandLine|contains", "'\"comsvcs.dll\"'"),
    ("CommandLine|contains", "'\\comsvcs.dll'"),
    ("CommandLine|endswith", "comsvcs.dll"),
    ("CommandLine", "comsvcs.dll"),
    ("ImageLoaded|contains", "comsvcs.dll"),
    ("CommandLine|base64|contains", "comsvcs.dll"),
    ("CommandLine|contains|cased", "COMSVCS.DLL"),
])
def test_sigma_filter_narrower_than_the_text_has_no_note(field, value):
    rule = filter_rule("selection and not filter_main", field, value)
    assert validate_sigma_yaml_blocks(rule, "Detect the LSASS dump with comsvcs.dll") == [(True, "STRICT_YAML_OK")]


@pytest.mark.parametrize("query, noted", [
    ("", False),
    ("Detecta volcados de memoria", False),
    ("Detect comsvcs.dll2", False),
    # The note is the same whatever the user wants: the code does not guess it
    ("Detect COMSVCS.DLL", True),
    ("Detect MiniDump but not comsvcs.dll", True),
])
def test_sigma_note_only_depends_on_the_text_of_the_question(query, noted):
    message = "filter discards command lines with: comsvcs.dll" if noted else "STRICT_YAML_OK"
    assert validate_sigma_yaml_blocks(filter_rule("selection and not filter_main"), query) == [(True, message)]


@pytest.mark.parametrize("name, expected", [
    ("_helper", (True, "STRICT_YAML_OK")),
    ("helper", (True, "filter discards command lines with: comsvcs.dll")),
    ('""', (True, "filter discards command lines with: comsvcs.dll")),
])
def test_sigma_them_ignores_helper_selections(name, expected):
    rule = f"""```yaml
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: backup.exe
  {name}:
    CommandLine|contains: comsvcs.dll
  condition: not 1 of them
```"""
    assert validate_sigma_yaml_blocks(rule, "Detect comsvcs.dll") == [expected]


@pytest.mark.parametrize("condition, error", [
    ("(selection and not filter_main", "unexpected end"),
    ("selection and not filter_main)", "unexpected ')'"),
    ("selection and and filter_main", "unexpected 'and'"),
    ("selection and", "unexpected end"),
    ("selection filter_main", "unexpected 'filter_main'"),
    ("1 of", "unexpected end"),
    ("selection of filter_*", "unexpected 'selection of filter_*'"),
    ("selection && filter_main", "unexpected character"),
    pytest.param("(" * 5000 + "selection" + ")" * 5000, "too many nested parentheses", id="deeply nested"),
])
def test_sigma_malformed_condition_is_rejected(condition, error):
    assert validate_sigma_yaml_blocks(filter_rule(condition)) == [(False, f"Sigma condition is malformed: {error}")]


def test_sigma_badge_uses_the_question():
    rule = filter_rule("selection and not filter_main")
    assert sigma_badge(rule, "Detecta comsvcs.dll") == " | Sigma YAML: STRUCTURE OK (filter discards command lines with: comsvcs.dll)"
    assert sigma_badge(rule, "") == " | Sigma YAML: STRUCTURE OK"
    assert sigma_badge("No rule here", "Detecta comsvcs.dll") == ""
    assert sigma_badge(filter_rule("selection and"), "") == " | Sigma YAML: WARN(Sigma condition is malformed: unexpected end)"


CUT = (False, "the answer ends inside the code block, so the rule may be incomplete")


@pytest.mark.parametrize("answer, expected", [
    # Real answer: the model repeated tags until it reached the token limit. What is left is still valid YAML
    (filter_rule("selection").removesuffix("```") + "tags:\n- attack.t1059.021\n- attack.t10", [CUT]),
    ("```yaml\ntitle: LSASS du", [CUT]),
    ("```yaml", [CUT]),
    (filter_rule("selection") + "\n\n```yml\ntitle: Second", [(True, "STRICT_YAML_OK"), CUT]),
    # The rule is complete and the cut is in the text or in a block of another language
    (filter_rule("selection") + "\n\nThis rule detects", [(True, "STRICT_YAML_OK")]),
    (filter_rule("selection") + "\n\n```powershell\nrundll32", [(True, "STRICT_YAML_OK")]),
    (filter_rule("selection").replace("\n```", "```"), [(True, "STRICT_YAML_OK")]),  # closed on the last line of the rule
    (filter_rule("selection").replace("\n```", "```") + "\n\n```yaml\ntitle: Second", [(True, "STRICT_YAML_OK"), CUT]),
    ("1. ```yaml\n   title: LSASS du", [CUT]),
    # A fence mentioned inside a sentence does not open a block
    ("Start a Sigma code block with `` ```yaml ``.", []),
])
def test_sigma_rule_cut_by_the_end_of_the_answer_is_reported(answer, expected):
    assert validate_sigma_yaml_blocks(answer) == expected


def test_sigma_selection_named_like_a_yaml_boolean():
    rule = "```yaml\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: a\n  on:\n    User: x\n  condition: {}\n```"
    assert validate_sigma_yaml_blocks(rule.format("selection and on")) == [(True, "STRICT_YAML_OK")]
    assert validate_sigma_yaml_blocks(rule.format("selection and off")) == [(False, "Sigma condition uses undefined selection(s): off")]


@pytest.mark.parametrize("condition, expected", [
    ("1", "Sigma 'detection' has no 'condition'"),
    ("1 of missing*", "Sigma condition uses undefined selection(s): missing*"),
])
def test_sigma_condition_without_text_or_match_is_rejected(condition, expected):
    rule = f"```yaml\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: a\n  condition: {condition}\n```"
    assert validate_sigma_yaml_blocks(rule) == [(False, expected)]


@pytest.mark.parametrize("query, ans, expected", [
    ("", "**T1003.001 \u2014 OS Credential Dumping: LSASS Memory**", "OK"),
    ("comsvcs.dll MiniDump on lsass.exe", "tags:\n- attack.t1003.001", "OK"),
    ("comsvcs.dll MiniDump on lsass.exe", "tags:\n- attack.t1003\n- attack.t1003.001", "OK"),
    ("comsvcs.dll MiniDump on lsass.exe", "tags:\n- attack.t1110\n- attack.t1003.001", "UNVERIFIED(T1110 is officially Brute Force)"),
    ("What is CVE-2025-5777?", "[CVE-2025-5777] is an OOB memory read.", "NO ATT&CK ID"),
    ("", "T1110 \u2014 LSASS Memory", "CORRECTED(Mismatch: T1110 (Brute Force) -> corrected to T1003.001 (LSASS Memory))"),
    # Real answers with a wrong ID and an invented or extended name
    ("What is the exact MITRE ATT&CK ID for NTDS?", "**T1543.002 \u2014 Domain Controller OS Credential Dumping: NTDS**",
     "UNVERIFIED(T1543.002 is officially Systemd Service)"),
    ("", "**T1558.003 \u2014 Domain Controller Object Dumping** (covers NTDS/SAM/DCSync).",
     "UNVERIFIED(T1558.003 is officially Kerberoasting)"),
    ("", "T1003.006 \u2014 OS Credential Dumping", "UNVERIFIED(T1003.006 is officially DCSync)"),
    # A correction to T1110.001 says nothing about T1110
    ("", "T1021.004 \u2014 Password Guessing. T1110.001 and T1110.",
     "CORRECTED(Mismatch: T1021.004 (SSH) -> corrected to T1110.001 (Password Guessing)), UNVERIFIED(T1110 is officially Brute Force)"),
    ("", "T1110 \u2014 LSASS Memory. T1021.004 too.",
     "CORRECTED(Mismatch: T1110 (Brute Force) -> corrected to T1003.001 (LSASS Memory)), UNVERIFIED(T1021.004 is officially SSH)"),
])
def test_stix_badge_says_ok_only_if_every_id_is_supported(query, ans, expected):
    _, warns = verify_and_annotate_attack_ids(ans, query, STIX)
    assert stix_badge(ans, query, warns, STIX) == f" | STIX check: {expected}"


def test_stix_badge_does_not_call_an_unlisted_id_corrected():
    _, warns = verify_and_annotate_attack_ids("T1110 \u2014 Brute Force", "", BUILTIN_ATTACK)
    assert stix_badge("T1110 \u2014 Brute Force", "", warns, BUILTIN_ATTACK) == (
        " | STIX check: UNVERIFIED(Unverified ATT&CK ID T1110 (offline fallback list))"
    )


@pytest.mark.parametrize("category, field, value, noted", [
    ("process_creation", "Image|endswith", "'\\comsvcs.dll'", True),  # written by the model: it never matches rundll32.exe
    ("process_creation", "Image|endswith", "['\\rundll32.exe', '\\comsvcs.dll']", True),
    ("process_creation", "OriginalFileName", "pwsh.dll", False),  # PowerShell 7
    ("process_creation", "Image|endswith", "':\\Program Files\\MyQ\\Server\\pcltool.dll'", False),  # in a SigmaHQ rule
    ("process_creation", "CommandLine|contains", "comsvcs.dll", False),
    ("image_load", "ImageLoaded|endswith", "'\\comsvcs.dll'", False),
    ("image_load", "Image|endswith", "'\\comsvcs.dll'", False),
])
def test_sigma_rule_that_expects_a_library_as_the_process(category, field, value, noted):
    rule = f"```yaml\nlogsource:\n  category: {category}\ndetection:\n  selection:\n  - {field}: {value}\n  condition: selection\n```"
    note = "Image is the program that runs, not a library: look for comsvcs.dll in CommandLine"
    assert validate_sigma_yaml_blocks(rule) == [(True, note if noted else "STRICT_YAML_OK")]


def test_sigma_rule_with_both_notes():
    rule = (
        "```yaml\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '\\comsvcs.dll'\n"
        "  filter:\n    CommandLine|contains: comsvcs.dll\n  condition: selection and not filter\n```"
    )
    assert validate_sigma_yaml_blocks(rule, "Detect comsvcs.dll") == [(True, (
        "filter discards command lines with: comsvcs.dll; "
        "Image is the program that runs, not a library: look for comsvcs.dll in CommandLine"
    ))]


@pytest.mark.parametrize("detection", [
    "  selection: &loop [*loop]\n  condition: selection",
    "  a0: &a0 [x]\n" + "".join(f"  a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]\n" for n in range(1, 12)) + "  condition: a11",
    "  a0: &a0 [x]\n" + "".join(f"  a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]\n" for n in range(1, 12))
    + "  b:\n    Image: [*a11]\n  c:\n    CommandLine|contains: [*a11]\n  condition: b and not c",
], ids=["loop", "nested", "nested values"])
def test_sigma_rule_with_yaml_aliases_ends(detection):
    rule = f"```yaml\nlogsource:\n  category: process_creation\ndetection:\n{detection}\n```"
    assert validate_sigma_yaml_blocks(rule, "Detect it") == [(True, "STRICT_YAML_OK")]


def test_attack_catalog_is_downloaded_from_its_fixed_version(monkeypatch):
    asked = []

    def urlopen(request, timeout):
        asked.append(request if isinstance(request, str) else request.full_url)
        raise OSError("offline")

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    assert load_attack_stix_map(pathlib.Path("no-such-folder/none.json")) == BUILTIN_ATTACK
    assert len(asked) == 1 and asked[0].endswith("/enterprise-attack-20.2.json")


RECORDS = """- [CVE-2021-42237] Sitecore / XP | added=2022-03-25 | dueDate=2022-04-15 | ransomware=Known | action=Apply updates.
- [ELK-CEA79DF1AC] Shadow File Modification | language=eql | severity=low | mitre=T1098, T1136 | query=file where process
- [LOL-DOTNET] Dotnet.exe | categories=Execute | mitre=T1218
- [PE-15(1)] Automation Support | Detect the presence of water."""


def test_records_are_split_by_their_heading():
    text = "Intro\n- [CVE-2026-142748/CVE-2026-105519] NemesIIS\n  See [T1190].\n* [T1190] Exploit Public-Facing Application"
    assert split_records(text) == {
        "CVE-2026-142748": "- [CVE-2026-142748/CVE-2026-105519] NemesIIS\n  See [T1190].",
        "CVE-2026-105519": "- [CVE-2026-142748/CVE-2026-105519] NemesIIS\n  See [T1190].",
        "T1190": "* [T1190] Exploit Public-Facing Application",
    }


@pytest.mark.parametrize("question, records, missing", [
    ("Summarize CVE-2020-0001 and T1005.", RECORDS, ["CVE-2020-0001", "T1005"]),
    ("Summarize cve-2021-42237.", RECORDS, []),
    ("Compare CVE-2021-42237 and CVE-2020-0001.", RECORDS, []),  # one of them is there: the model can answer
    ("What is PE-15?", RECORDS, ["PE-15"]),  # an enhancement is not its parent control
    ("What is PE-15(1)?", RECORDS, []),
    ("Which rule covers T1136?", RECORDS, []),  # mentioned inside another record
    ("Which one is urgent?", RECORDS, []),
    ("Compare from-1 to-10", RECORDS, []),  # not a NIST control
    ("Summarize CVE-2020-0001.", "An advisory without IDs.", []),
])
def test_missing_records(question, records, missing):
    assert missing_records(question, records) == missing


@pytest.mark.parametrize("question, answer, problems", [
    ("Report dueDate and ransomware of CVE-2021-42237.", "Due 2022-04-15, ransomware Known.", []),
    ("Report dueDate and ransomware of CVE-2021-42237.", "Due 2022-04-15.", ["does not give ransomware=Known of CVE-2021-42237"]),
    ("Report the dueDate of CVE-2021-42237.", "Sitecore XP, due 2022-05-15.",
     ["gives 2022-05-15, which is not in the records", "does not give dueDate=2022-04-15 of CVE-2021-42237"]),
    # A score, a version or a date that the records do not have. The digits of an ID are not a number
    ("What CVSS score does CVE-2021-42237 have?", "Sitecore XP has 9.8.", ["gives 9.8, which is not in the records"]),
    ("Is CVE-2021-42237 fixed in 10.3?", "The Sitecore XP record does not name 10.3. See T1003.001.",
     ["names T1003.001, which is not in the records"]),
    # The answers of the model that this rule was written for
    ("Report the severity of ELK-CEA79DF1AC.", "The exact record `ELK-CEA79DF1AC` is not present in the supplied Records.",
     ["gives no data from ELK-CEA79DF1AC"]),
    ("Report the severity of ELK-CEA79DF1AC.", "[ELK-CEA79DF1AC] is present in the supplied Records.", ["gives no data from ELK-CEA79DF1AC"]),
    ("Report the severity of ELK-CEA79DF1AC.", "Severity low [SIG-DEADBEEF00].", ["names SIG-DEADBEEF00, which is not in the records"]),
    # One digit too many, in a right refusal of the model
    ("What CVSS score does CVE-2021-42237 have?", "The Sitecore XP record has no CVSS score for CVE-2021-422377.",
     ["names CVE-2021-422377, which is not in the records"]),
    ("Severity of ELK-CEA79DF1AC?", "Low. It is not about LOL-Bins.", []),
    # Both records have the field, and the question wants it from one
    ("MITRE ID of LOL-DOTNET and severity of ELK-CEA79DF1AC?", "Dotnet.exe is T1218 and the severity is low.", []),
    ("MITRE ID of LOL-DOTNET and severity of ELK-CEA79DF1AC?", "Dotnet.exe, severity low.",
     ["does not give mitre=T1218 of LOL-DOTNET or mitre=T1098, T1136 of ELK-CEA79DF1AC"]),
    ("Explain the query language of ELK-CEA79DF1AC.", "It uses eql.", []),  # free text is not expected word for word
    ("Compare CVE-2021-42237 and CVE-2020-0001.", "Sitecore XP was added first.", ["CVE-2020-0001 is not in the records"]),
    ("Which one is urgent?", "The Sitecore one [CVE-2021-42237].", []),
    ("Is the severity of ELK-CEA79DF1AC low?", "Yes, low.", []),  # a right answer can repeat the question
])
def test_check_records(question, answer, problems):
    asked, found, _ = check_records(answer, question, RECORDS)
    assert asked == [rid for rid in ("CVE-2021-42237", "LOL-DOTNET", "ELK-CEA79DF1AC") if rid in question]
    assert found == problems


def test_a_field_given_for_only_one_record_is_shown():
    records = RECORDS + "\n- [CVE-2020-0001] Other | dueDate=2020-01-01"
    question = "Report the dueDate of CVE-2021-42237 and CVE-2020-0001."
    assert check_records("Sitecore XP: 2022-04-15. Other: 2020-01-01.", question, records) == (["CVE-2021-42237", "CVE-2020-0001"], [], [])
    assert records_badge("Sitecore XP and Other: 2022-04-15.", question, records) == (
        " | Records: TERMS FOUND, MEANING NOT CHECKED(CVE-2021-42237, CVE-2020-0001; dueDate only of CVE-2021-42237) | Earliest dueDate: 2020-01-01 (CVE-2020-0001)"
    )


def test_a_denied_value_is_not_shown_as_right():
    # The rules do not understand sentences, so the badge only says that the words are in the answer
    badge = records_badge("Sitecore XP: ransomware use is not Known.", "Is CVE-2021-42237 used by ransomware?", RECORDS)
    assert badge == " | Records: TERMS FOUND, MEANING NOT CHECKED(CVE-2021-42237)"


def test_text_after_the_fields_is_not_part_of_them():
    record = "- [CVE-2021-42237] Sitecore / XP | ransomware=Known\nApply updates."
    assert check_records("Known.", "Report ransomware of CVE-2021-42237.", record) == (["CVE-2021-42237"], [], [])


def test_a_longer_id_is_not_the_one_of_the_record():
    record = "- [T1059] Command and Scripting Interpreter"
    badge = " | Records: UNVERIFIED(the question names no record)"
    assert records_badge("Command and Scripting Interpreter.", "Summarize T1059.0011.", record) == badge
    assert requested_ids("Summarize T1059. Then T1059.001.") == ["T1059", "T1059.001"]


def test_earliest_due_date_needs_every_requested_record():
    records = "- [CVE-2020-0001] A | dueDate=2021-11-17\n- [CVE-2020-0002] B | dueDate=2025-03-11"
    question = "Which is due first: CVE-2020-0001, CVE-2020-0002 or CVE-2020-0003?"
    assert records_badge("A and B.", question, records) == " | Records: CHECK(CVE-2020-0003 is not in the records)"


def test_an_id_mentioned_in_another_record_has_no_record():
    records = "- [CVE-2020-0002] B | dueDate=2025-03-11 | action=Supersedes CVE-2020-0001\n- [CVE-2020-0003] C | dueDate=2026-01-01"
    question = "Which is due first, CVE-2020-0001 or CVE-2020-0002?"
    assert records_badge("B is.", question, records) == " | Records: CHECK(CVE-2020-0001 is only mentioned in another record)"
    # Records list techniques as data, so asking about that link is right
    badge = " | Records: TERMS FOUND, MEANING NOT CHECKED(LOL-DOTNET)"
    assert records_badge("Dotnet.exe is T1218.", "Is LOL-DOTNET mapped to T1218?", RECORDS) == badge


@pytest.mark.parametrize("question, due", [
    ("Which is due first, CVE-2020-0002 or CVE-2020-0003?", "2025-03-11 (CVE-2020-0002)"),
    ("Which one is due first?", "2021-11-17 (CVE-2020-0001)"),
    ("When is CVE-2020-0002 due?", ""),
    ("Which is due first, CVE-2020-0002 or CVE-2020-0004?", ""),  # its date is not known
])
def test_earliest_due_date_is_among_the_requested_records(question, due):
    records = "\n".join(f"- [CVE-2020-{n:04}] A | {rest}" for n, rest in enumerate(
        ["dueDate=2021-11-17", "dueDate=2025-03-11", "dueDate=2026-01-01", "action=Patch"], 1))
    assert earliest_due(records, question) == due


@pytest.mark.parametrize("question, records, badge", [
    ("Severity of ELK-CEA79DF1AC?", RECORDS, " | Records: TERMS FOUND, MEANING NOT CHECKED(ELK-CEA79DF1AC)"),
    ("Ransomware of CVE-2021-42237?", RECORDS, " | Records: CHECK(gives no data from CVE-2021-42237)"),
    ("Which one is low?", RECORDS, " | Records: UNVERIFIED(the question names no record)"),
    ("Severity of ELK-CEA79DF1AC?", "", ""),
])
def test_records_badge(question, records, badge):
    assert records_badge("Its severity is low.", question, records) == badge


@pytest.mark.parametrize("dates, due", [
    (["2025-03-11", "2021-11-17"], "2021-11-17 (CVE-2020-0002)"),
    (["2021-11-17", "2021-11-17", "2025-03-11"], "2021-11-17 (CVE-2020-0001, CVE-2020-0002)"),
    (["2021-11-17"], ""),
    (["2021-11-17", "2021-11-17"], ""),  # nothing to choose
    (["2021-11-17", "soon"], ""),
])
def test_earliest_due_date(dates, due):
    records = "\n".join(f"- [CVE-2020-{n:04}] A / B | dueDate={date}" for n, date in enumerate(dates, 1))
    assert records_badge("Patch it.", "Which one is first?", records) == (
        " | Records: UNVERIFIED(the question names no record)" + (f" | Earliest dueDate: {due}" if due else "")
    )


def test_record_rules_are_fast_with_long_text():
    text = "[" + "CVE-2021-42237/" * 20_000 + " LOL-" + "A." * 50_000 + " | a=" * 20_000
    assert split_records(text) == {}
    missing = "CVE-2021-42237, LOL-" + "A." * 49_999 + "A"
    assert check_records(text, text, "- [SIG-DEADBEEF00] Other") == ([], [f"{missing} is not in the records"], [])
