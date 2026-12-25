#!/usr/bin/env python3
"""
Deterministic Security Verifiers & Offline Tools for RenegadeSec-4B v1.0
- MITRE ATT&CK Enterprise STIX ID <-> Official Name verifier & mismatch detector/corrector
- MITRE CWE Top-35 ID verifier
- Strict Sigma YAML validator (catches duplicate YAML keys that yaml.safe_load silently drops)
- Safe offline PowerShell -EncodedCommand (UTF-16LE / UTF-8) decoder
- Pre-retrieval ATT&CK indicator matcher for high-risk sub-technique families (e.g. T1003.001..008)
"""

from __future__ import annotations

import base64
import fnmatch
import functools
import json
import pathlib
import re
import urllib.request
import yaml

ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)

# Built-in offline fallback for core ATT&CK sub-techniques (enriched live from STIX when network/cache available)
BUILTIN_ATTACK: dict[str, tuple[str, str]] = {
    "T1003": ("OS Credential Dumping", "credential-access"),
    "T1003.001": ("LSASS Memory", "credential-access"),
    "T1003.002": ("Security Account Manager", "credential-access"),
    "T1003.003": ("NTDS", "credential-access"),
    "T1003.004": ("LSA Secrets", "credential-access"),
    "T1003.005": ("Cached Domain Credentials", "credential-access"),
    "T1003.006": ("DCSync", "credential-access"),
    "T1003.007": ("Proc Filesystem", "credential-access"),
    "T1003.008": ("/etc/passwd and /etc/shadow", "credential-access"),
    "T1021.002": ("SMB/Windows Admin Shares", "lateral-movement"),
    "T1021.006": ("Windows Remote Management", "lateral-movement"),
    "T1027": ("Obfuscated Files or Information", "defense-evasion"),
    "T1053.005": ("Scheduled Task", "execution, persistence, privilege-escalation"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.002": ("AppleScript", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1059.004": ("Unix Shell", "execution"),
    "T1059.005": ("Visual Basic", "execution"),
    "T1059.006": ("Python", "execution"),
    "T1059.007": ("JavaScript", "execution"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1140": ("Deobfuscate/Decode Files or Information", "defense-evasion"),
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1202": ("Indirect Command Execution", "defense-evasion"),
    "T1218.005": ("Mshta", "defense-evasion"),
    "T1218.010": ("Regsvr32", "defense-evasion"),
    "T1218.011": ("Rundll32", "defense-evasion"),
    "T1505.003": ("Web Shell", "persistence"),
    "T1543.003": ("Windows Service", "persistence, privilege-escalation"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence, privilege-escalation"),
    "T1550.002": ("Pass the Hash", "defense-evasion, lateral-movement"),
    "T1558.001": ("Golden Ticket", "credential-access"),
    "T1558.003": ("Kerberoasting", "credential-access"),
    "T1558.004": ("AS-REP Roasting", "credential-access"),
    "T1566": ("Phishing", "initial-access"),
}

# Semantic keyword -> canonical sub-technique ID (prevents sibling confusions like T1003.002/005 vs T1003.001!)
INDICATOR_TO_ATTACK: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"\b(lsass|minidump|comsvcs\.dll|procdump|sekurlsa)\b", re.I), ["T1003.001"]),
    (re.compile(r"\b(rundll32(?:\.exe)?)\b", re.I), ["T1218.011"]),
    (re.compile(r"\b(hkLM\\sam|reg\s+save\s+.*sam|security\s+account\s+manager)\b", re.I), ["T1003.002"]),
    (re.compile(r"\b(ntds\.dit|ntdsutil)\b", re.I), ["T1003.003"]),
    (re.compile(r"\b(lsa\s+secrets)\b", re.I), ["T1003.004"]),
    (re.compile(r"\b(dcc2|mscash|cached\s+domain\s+credentials)\b", re.I), ["T1003.005"]),
    (re.compile(r"\b(dcsync|lsadump::dcsync|ms-drsr)\b", re.I), ["T1003.006"]),
    (re.compile(r"\b(kerberoast(?:ing|ed)?|4769.*0x17|spn.*tgs)\b", re.I), ["T1558.003"]),
    (re.compile(r"\b(as-?rep[\s-]*roast(?:ing|ed)?)\b", re.I), ["T1558.004"]),
    (re.compile(r"\b(golden\s+ticket|krbtgt)\b", re.I), ["T1558.001"]),
    (re.compile(r"\b(pass[\s-]+the[\s-]+hash|pth)\b", re.I), ["T1550.002"]),
    (re.compile(r"\b(mshta(?:\.exe)?)\b", re.I), ["T1218.005"]),
    (re.compile(r"\b(regsvr32(?:\.exe)?)\b", re.I), ["T1218.010"]),
    (re.compile(r"\b(schtasks|scheduled\s+task)\b", re.I), ["T1053.005"]),
    (re.compile(r"\b(webshell|web\s+shell)\b", re.I), ["T1505.003"]),
]

BUILTIN_CWE: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-125": "Out-of-bounds Read",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-269": "Improper Privilege Management",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-362": "Race Condition",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference ('XXE')",
    "CWE-639": "Authorization Bypass Through User-Controlled Key ('IDOR / BOLA')",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1321": "Prototype Pollution",
    "CWE-1336": "Improper Neutralization of Special Elements Used in a Template Engine ('SSTI')",
}

# PowerShell accepts any unambiguous prefix of -EncodedCommand, the -ec alias, and "/" instead of "-"
_ENC_FLAGS = "|".join(["encodedcommand"[:i] for i in range(14, 0, -1)] + ["ec"])
PS_ENC_RE = re.compile(rf"(?<![\w/-])[-/](?:{_ENC_FLAGS})\s+['\"]?([A-Za-z0-9+/=]{{12,}})['\"]?", re.I)
TID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.I)
YAML_BLOCK_RE = re.compile(r"```(?:yaml|yml)\s*(.*?)```", re.S | re.I)


class StrictNoDupLoader(yaml.SafeLoader):
    """YAML SafeLoader that raises ValueError on duplicate mapping keys."""


def _construct_mapping_no_dup(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if isinstance(key, bool):
            key = key_node.value  # YAML 1.1 reads a selection named `on` or `no` as a boolean
        if key in mapping:
            raise ValueError(f"Duplicate YAML key detected: '{key}' (use '|contains|all' list instead)")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictNoDupLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_dup,
)


def load_attack_stix_map(cache_path: pathlib.Path | None = None, fetch_online: bool = True) -> dict[str, tuple[str, str]]:
    """Load official MITRE ATT&CK Enterprise ID -> (name, tactics) map with offline fallback."""
    out = dict(BUILTIN_ATTACK)
    raw_data = None
    if cache_path and cache_path.exists():
        try:
            raw_data = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            raw_data = None
    if raw_data is None and fetch_online:
        try:
            req = urllib.request.Request(ATTACK_STIX_URL, headers={"User-Agent": "RenegadeSec-4B-Verifier/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw_bytes = resp.read()
            raw_data = json.loads(raw_bytes.decode("utf-8"))
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_bytes(raw_bytes)
        except Exception:
            raw_data = None
    if isinstance(raw_data, dict):
        for obj in raw_data.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext = [
                r.get("external_id")
                for r in obj.get("external_references", [])
                if r.get("source_name") == "mitre-attack" and r.get("external_id")
            ]
            if not ext:
                continue
            tid = ext[0].upper()
            tactics = ", ".join(
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            )
            out[tid] = (str(obj.get("name", "")).strip(), tactics)
    return out


def suggest_attack_candidates(query: str, attack_map: dict[str, tuple[str, str]]) -> list[str]:
    """Deterministically retrieve verified ATT&CK STIX reference lines for known high-signal indicators."""
    ids: list[str] = []
    for pat, tids in INDICATOR_TO_ATTACK:
        if pat.search(query):
            for tid in tids:
                if tid not in ids and tid in attack_map:
                    ids.append(tid)
    return [f"- [{tid}] {attack_map[tid][0]} | tactics={attack_map[tid][1]}" for tid in ids]


def safe_decode_ps_enc(text: str) -> list[tuple[str, str, str]]:
    """Safely decode PowerShell -EncodedCommand Base64 (UTF-16LE / UTF-8) offline without execution."""
    hits: list[tuple[str, str, str]] = []
    for m in PS_ENC_RE.finditer(text):
        b64 = m.group(1)
        pad = "=" * ((4 - len(b64) % 4) % 4)
        try:
            raw = base64.b64decode(b64 + pad, validate=False)
            dec = None
            if len(raw) >= 2 and len(raw) % 2 == 0:
                try:
                    cand = raw.decode("utf-16le")
                    if sum(c.isprintable() or c in "\r\n\t" for c in cand) / max(1, len(cand)) > 0.85:
                        dec = ("UTF-16LE", cand)
                except Exception:
                    pass
            if dec is None:
                cand = raw.decode("utf-8", errors="ignore")
                if cand and sum(c.isprintable() or c in "\r\n\t" for c in cand) / max(1, len(cand)) > 0.85:
                    dec = ("UTF-8", cand)
            if dec:
                hits.append((b64[:24], dec[0], dec[1]))
        except Exception:
            pass
    return hits


def _has_sigma_condition(detection: dict) -> bool:
    condition = detection.get("condition")
    conditions = condition if isinstance(condition, list) else [condition]
    return bool(conditions) and all(isinstance(c, str) and c.strip() for c in conditions)


def _undefined_sigma_selections(detection: dict) -> list[str]:
    """Selection names used in `condition` that `detection` never defines (wildcards allowed)."""
    conditions = detection["condition"]
    names = [k for k in detection if k not in ("condition", "timeframe")]
    missing: list[str] = []
    for cond in conditions if isinstance(conditions, list) else [conditions]:
        for token in re.findall(r"[\w*.-]+", str(cond).split("|")[0]):
            if token.lower() in {"and", "or", "not", "of", "all", "them"} or token.isdigit():
                continue
            if not any(fnmatch.fnmatchcase(str(n), token) for n in names):
                missing.append(token)
    return missing


EXCLUDE_RE = re.compile(r"\b(exclu\w*|except\w*|salvo|ignor\w*|omit\w*|without|sin|filtr\w*|filter\w*)\b", re.I)
# Words that start a new request, so an earlier "excluding" no longer applies
# ("exclude commands including X" is still one exclusion, but "and include X" is a new request)
DETECT_RE = re.compile(
    r"[.;:\n]\s|\b(detect\w*|find|alert\w*|write|busca\w*|encuentra\w*|escribe\w*|cover\w*|cubr\w*|cobertura|but|pero|"
    r"(?:and|y|e|also|tambi[e\u00e9]n)\s+inclu(?:de|ye|ya|ir))\b", re.I,
)
# Text that the requested command line itself contains. Technique names and targets such as lsass are not:
# a rule that filters out the word "Kerberoasting" can still detect the attack.
LITERAL_RE = re.compile(
    r"comsvcs\.dll|minidump|procdump|sekurlsa|rundll32(?:\.exe)?|mshta(?:\.exe)?|regsvr32(?:\.exe)?|schtasks|"
    r"ntdsutil|ntds\.dit|lsadump::dcsync|hklm\\sam", re.I,
)


# "do not exclude X" asks for X
NOT_EXCLUDE_RE = re.compile(r"\b(?:not|don['\u2019]t|never|no|sin|without)\s+(?:exclu|omit|ignor|filt)\w*", re.I)


def _evaluate_condition(condition: str, names: list[str], active: str = "") -> bool | None:
    """
    Value of a Sigma condition for an event in which the selection `active` is true.
    The other selections are unknown (None), so False means that no such event can match.
    Raises ValueError if the condition is malformed.
    """
    condition = condition.split("|")[0]
    tokens = re.findall(r"[()]|[\w*.-]+", condition)
    if re.sub(r"[()\s]|[\w*.-]+", "", condition):
        raise ValueError("unexpected character")
    pos = 0

    def peek() -> str:
        return tokens[pos].lower() if pos < len(tokens) else ""

    def take() -> str:
        nonlocal pos
        if pos == len(tokens):
            raise ValueError("unexpected end")
        pos += 1
        return tokens[pos - 1]

    def either(values: list[bool | None]) -> bool | None:
        return True if True in values else None if None in values else False

    def negate(value: bool | None) -> bool | None:
        return None if value is None else not value

    def parse_or() -> bool | None:
        values = [parse_and()]
        while peek() == "or":
            take()
            values.append(parse_and())
        return either(values)

    def parse_and() -> bool | None:
        values = [parse_not()]
        while peek() == "and":
            take()
            values.append(parse_not())
        return negate(either([negate(v) for v in values]))

    def parse_not() -> bool | None:
        if peek() == "not":
            take()
            return negate(parse_not())
        if peek() == "(":
            take()
            value = parse_or()
            if take() != ")":
                raise ValueError("unbalanced parentheses")
            return value
        token = take()
        if token.lower() in ("and", "or", "of", ")"):
            raise ValueError(f"unexpected '{token}'")
        if peek() != "of":
            return True if token == active else None
        take()
        pattern = take()
        if pattern in "()" or not re.fullmatch(r"\d+|all|any", token, re.I):
            raise ValueError(f"unexpected '{token} of {pattern}'")
        # "them" leaves out the helpers whose name starts with an underscore
        group = [n for n in names if (not n.startswith("_") if pattern.lower() == "them" else fnmatch.fnmatchcase(n, pattern))]
        if active not in group:
            return None
        # One true selection settles "1 of" and "any of"; "all of" also needs the rest
        return True if token.lower() in ("1", "any") or len(group) == 1 else None

    try:
        value = parse_or()
    except RecursionError:
        raise ValueError("too many nested parentheses") from None
    if pos != len(tokens):
        raise ValueError(f"unexpected '{tokens[pos]}'")
    return value


def _condition_error(detection: dict) -> str:
    """Why `condition` cannot be read as a Sigma expression, or "" if it can."""
    conditions = detection["condition"]
    for condition in conditions if isinstance(conditions, list) else [conditions]:
        try:
            _evaluate_condition(condition, [])
        except ValueError as e:
            return str(e)
    return ""


def _asks_for(query: str, indicator: str) -> bool:
    """Whether the question names an indicator to detect it, not to exclude it."""
    query = NOT_EXCLUDE_RE.sub("detect", query)
    for mention in re.finditer(rf"(?<!\w){re.escape(indicator)}(?!\w)", query, re.I):
        exclusions = list(EXCLUDE_RE.finditer(query, 0, mention.start()))
        if not exclusions or DETECT_RE.search(query, exclusions[-1].end(), mention.start()):
            return True
    return False


def _other_field_values(detection: dict) -> str:
    """Text of every value that the rule looks for in a field other than CommandLine, in lower case."""
    found: list[str] = []

    def walk(node: object, field: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, str(key).lower().split("|")[0])
        elif isinstance(node, list):
            for value in node:
                walk(value, field)
        elif field not in ("", "commandline"):
            found.append(str(node).lower())

    for name, selection in detection.items():
        if name not in ("condition", "timeframe"):
            walk(selection, "")
    return "\n".join(found)


def _excluded_targets(detection: dict, query: str) -> list[str]:
    """
    Attack indicators named in the question that a command-line filter of the rule discards on its own.
    Filters on Image and similar fields are left out: rules for renamed binaries exclude the real one on purpose.
    """
    conditions = detection["condition"]
    names = [str(k) for k in detection if k not in ("condition", "timeframe")]
    # A rule that looks for ImageLoaded: comsvcs.dll still matches if the command line does not name the file
    elsewhere = _other_field_values(detection)
    hits: list[str] = []
    for name in names:
        selection = detection.get(name)
        # With several fields the filter is narrower than the indicator, e.g. one known parent process
        if not isinstance(selection, dict) or len(selection) != 1:
            continue
        # Several conditions are alternatives: one that can still match is enough
        if any(
            _evaluate_condition(c, names, name) is not False
            for c in (conditions if isinstance(conditions, list) else [conditions])
        ):
            continue
        field, values = next(iter(selection.items()))
        base, *modifiers = str(field).lower().split("|")
        values = values if isinstance(values, list) else [values]
        # Other modifiers, such as cased or base64, change what the value matches
        if base != "commandline" or not set(modifiers) <= {"contains", "all"} or ("all" in modifiers and len(values) > 1):
            continue
        for value in map(str, values):
            anywhere = "contains" in modifiers or (value.startswith("*") and value.endswith("*"))
            indicator = value.strip("*")  # quotes, spaces or a path make the filter narrower
            if not anywhere or not LITERAL_RE.fullmatch(indicator) or indicator.lower() in elsewhere:
                continue
            if _asks_for(query, indicator) and value not in hits:
                hits.append(value)
    return hits


def validate_sigma_yaml_blocks(text: str, query: str = "") -> list[tuple[bool, str]]:
    """
    Validate every fenced YAML block in an assistant reply using StrictNoDupLoader.
    With the user's question, also reject rules whose filter discards what they were asked to detect.
    """
    results: list[tuple[bool, str]] = []
    for m in YAML_BLOCK_RE.finditer(text):
        block = m.group(1).strip()
        try:
            parsed = yaml.load(block, Loader=StrictNoDupLoader)
            if not (isinstance(parsed, dict) and "detection" in parsed and "logsource" in parsed):
                results.append((False, "YAML parsed but missing required Sigma keys ('logsource'/'detection')"))
            elif not (isinstance(parsed["detection"], dict) and _has_sigma_condition(parsed["detection"])):
                results.append((False, "Sigma 'detection' has no 'condition'"))
            elif missing := _undefined_sigma_selections(parsed["detection"]):
                results.append((False, f"Sigma condition uses undefined selection(s): {', '.join(missing)}"))
            elif error := _condition_error(parsed["detection"]):
                results.append((False, f"Sigma condition is malformed: {error}"))
            elif excluded := _excluded_targets(parsed["detection"], query):
                results.append((False, f"Sigma filter excludes what was asked: {', '.join(excluded)}"))
            else:
                results.append((True, "STRICT_YAML_OK"))
        except Exception as e:
            results.append((False, str(e)))
    return results


def sigma_badge(answer: str, query: str) -> str:
    """
    Result of the Sigma check as shown in the audit line of the chat, or "" if there is no rule.
    The check covers the structure of the rule, not whether it detects the attack.
    """
    checks = validate_sigma_yaml_blocks(answer, query)
    return " | Sigma YAML: " + ", ".join("STRUCTURE OK" if ok else f"WARN({msg})" for ok, msg in checks) if checks else ""


@functools.lru_cache(maxsize=4)
def _name_index(entries: tuple[tuple[str, str], ...]) -> tuple[dict[str, frozenset[str]], re.Pattern[str]]:
    """Official name -> IDs (some names are shared by several techniques), and one pattern that finds any name."""
    ids: dict[str, set[str]] = {}
    for tid, name in entries:
        ids.setdefault(name.lower(), set()).add(tid)
    longest_first = sorted(ids, key=lambda n: (-len(n), n))
    pattern = re.compile(rf"(?<!\w)(?:{'|'.join(map(re.escape, longest_first))})(?!\w)", re.I)
    return {n: frozenset(s) for n, s in ids.items()}, pattern


# "T1059.001 != DCSync" denies the pair instead of stating it
_PAIR_GAP = re.compile(r"(?:(?!!=|=/=|<>)[^\w\n.;)\u2260])*")
_LIST_GAP = re.compile(r"\s*(?:[,/&]|and|or|y|e|o)\s*", re.I)
# "rundll32.exe" is a file, not the name of the technique
_LABEL_END = re.compile(r"\s*(?:$|(?!\.\w)[^\w\s]|(?:and|or|y|e|o)\b)", re.I)
_TECHNIQUE_AFTER = re.compile(r"\.dit\b|\s+(?:sub-?)?(?:technique|t[e\u00e9]cnica)s?\b", re.I)
_TECHNIQUE_BEFORE = re.compile(r"\b(?:sub-?)?(?:technique|t[e\u00e9]cnica)\s+$", re.I)
# Another item of a list, written with a name that is not the official one: "NTDS and SAM", "MS-CASH, DCSync"
_OTHER_ITEM_AFTER = re.compile(r"(?:\s*\([^()\n]*\)|(?:\s+\w+){0,2}?)\s*(?:[/&]|\b(?i:and|or|y|e|o)\b|,(?=\s*(?:[A-Z]|\w+[.-]\w)))\s*\w")
_OTHER_ITEM_BEFORE = re.compile(r"[\w)]\s*(?:[,/&]|\b(?:and|or|y|e|o)\b)\s*$", re.I)
# "SAM: T1003.002" or "SAM (T1003.002": the ID already has a name, although not the official one
_NAMED_BEFORE = re.compile(r"\w\W*[:=(]\W*$")


def _listed_ids(line: str, ids: list, labels: list, after_id: list, before_id: list) -> dict[int, tuple | None]:
    """
    Name of each ID in "T1003.001 and T1003.002: LSASS Memory and Security Account Manager", by position in `ids`.
    None means that the order of the names is not certain, so nothing can be concluded about that ID.
    """
    def same_list(a: tuple, b: tuple) -> bool:
        return _LIST_GAP.fullmatch(line, a[1], b[0]) is not None

    found: dict[int, tuple | None] = {}
    first = 0
    while first < len(ids):
        last = first
        while last + 1 < len(ids) and same_list(ids[last], ids[last + 1]):
            last += 1
        run = range(first, last + 1)
        first = last + 1
        if len(run) < 2:
            continue
        # "T1003.001 and T1003.003: LSASS Memory dump and ntds.dit copy": its own name comes later in the line
        alone = [label for label in labels if label not in after_id and label not in before_id]
        found.update({k: None for k in run if any(ids[k][2] in label[3] for label in alone)})
        after, before = [], []
        if after_id[last]:
            after = [after_id[last]]
            for label in labels[labels.index(after[0]) + 1:]:
                if not same_list(after[-1], label):
                    break
                after.append(label)
            # In "...: LSASS Memory, NTDS: T1003.003" the last name belongs to the next ID
            if len(after) > 1 and any(after[-1] is label for label in before_id[last + 1:]):
                after.pop()
        if before_id[run[0]]:
            before = [before_id[run[0]]]
            for label in reversed(labels[:labels.index(before[0])]):
                if not same_list(label, before[0]):
                    break
                before.insert(0, label)
            if len(before) > 1 and any(before[0] is label for label in after_id[:run[0]]):
                before.pop(0)
        # With names on both sides, each ID has its own neighbour and this is not a list
        if bool(after) == bool(before):
            continue
        names = after or before
        if after:
            more = _OTHER_ITEM_AFTER.match(line, names[-1][1]) and not any(
                _LIST_GAP.fullmatch(line, names[-1][1], token[0]) for token in (*ids, *labels) if token[0] >= names[-1][1]
            )
        else:
            more = _OTHER_ITEM_BEFORE.search(line[:names[0][0]]) and not any(
                _LIST_GAP.fullmatch(line, token[1], names[0][0]) for token in (*ids, *labels) if token[1] <= names[0][0]
            )
        if len(names) < 2 and not more:
            continue
        edge, near = (ids[last], names[0]) if after else (ids[run[0]], names[-1])
        named = _NAMED_BEFORE.search(line[:names[0][0] if before else ids[run[0]][0]])
        if not more and not named and len(names) == len(run):
            found.update(zip(run, names))
        elif edge[2] in near[3] or all(any(ids[k][2] in label[3] for label in names) for k in run):
            found.update({k: None for k in run})
        elif more and not named and len(names) < len(run):
            # Names that are not official leave their ID without a conclusion
            found.update({k: None for k in run})
            found.update(zip(run, names) if after else zip(reversed(run), reversed(names)))
    return found


def _mislabeled_ids(
    text: str, attack_map: dict[str, tuple[str, str]], expected: set[str]
) -> dict[str, list[frozenset[str]]]:
    """
    IDs written next to the official name of another technique: {cited ID: [real IDs of each wrong name]}.
    `expected` holds the IDs that the indicators in the conversation point to.
    Only direct pairs count ("T1003.005 - LSASS Memory", "LSASS Memory (T1003.005)"), never names inside a sentence.
    """
    index, name_re = _name_index(tuple(sorted((tid, name) for tid, (name, _) in attack_map.items() if name)))
    wrong: dict[str, list[frozenset[str]]] = {}
    for line in text.splitlines():
        ids = [(m.start(), m.end(), m.group(1).upper()) for m in TID_RE.finditer(line)]
        if not ids:
            continue
        # Ignoring case also matches look-alikes such as a dotless i, which are not in the index
        names = [
            (m.start(), m.end(), m.group(0), index[m.group(0).lower()])
            for m in name_re.finditer(line) if m.group(0).lower() in index
        ]
        # "OS Credential Dumping: LSASS Memory" is one label, and its last part is the specific one
        labels: list[tuple[int, int, str, frozenset[str]]] = []
        for start, end, name, real_ids in names:
            if word := _TECHNIQUE_AFTER.match(line, end):
                end = word.end()
            prev = labels[-1] if labels else None
            if word := _TECHNIQUE_BEFORE.search(line, prev[1] if prev else 0, start):
                start = word.start()
            joined = prev and re.fullmatch(r"\s*[^\w\s,;.)]+\s*", line[prev[1]:start])
            if joined and any(i.split(".")[0] in prev[3] for i in real_ids):
                start = labels.pop()[0]
                if line.count("(", start, end) > line.count(")", start, end) and (close := re.compile(r"\s*\)").match(line, end)):
                    end = close.end()
            labels.append((start, end, name, real_ids))

        def is_gap(start: int, end: int) -> bool:
            return start <= end and _PAIR_GAP.fullmatch(line, start, end) is not None

        def is_own(tid: str, label: tuple[int, int, str, frozenset[str]]) -> bool:
            """Its own name, or its parent's: "T1003.005 - OS Credential Dumping: MS-CASH" is not wrong."""
            return tid in label[3] or tid.split(".")[0] in label[3]

        # Only neighbours can form a pair, so look at the closest label on each side of every ID
        after_id = [next((n for n in labels if n[0] >= i[1]), None) for i in ids]
        before_id = [next((n for n in reversed(labels) if n[1] <= i[0]), None) for i in ids]
        after_id = [n if n and is_gap(i[1], n[0]) else None for i, n in zip(ids, after_id)]
        before_id = [n if n and is_gap(n[1], i[0]) else None for i, n in zip(ids, before_id)]
        # When IDs and names alternate and none is left over, the first one tells which name goes with each ID
        order = "".join(kind for _, kind in sorted([(i[0], "I") for i in ids] + [(n[0], "N") for n in labels]))
        # "OS Credential Dumping: T1003.003 - NTDS" starts with the parent, so there the first one tells nothing
        parent_first = before_id[0] and after_id[0] and ids[0][2] not in before_id[0][3] and ids[0][2] in after_id[0][3]
        if len(ids) > 1 and order == "IN" * len(ids) and all(after_id) and not _NAMED_BEFORE.search(line[:ids[0][0]]):
            before_id = [None] * len(ids)
        elif len(ids) > 1 and order == "NI" * len(ids) and all(before_id) and not parent_first:
            after_id = [None] * len(ids)
        taken = {n for i, *near in zip(ids, after_id, before_id) for n in near if n and i[2] in n[3]}
        listed = _listed_ids(line, ids, labels, after_id, before_id)
        for k, (start, end, tid) in enumerate(ids):
            if listed.get(k):
                name = listed[k]
                if not is_own(tid, name) and tid not in {i.split(".")[0] for i in name[3]}:
                    found = wrong.setdefault(tid, [])
                    if name[3] not in found:
                        found.append(name[3])
                continue
            # A name that already follows the same ID belongs to that pair, not to this one
            used = any(
                ids[j][2] == tid and after_id[j] is before_id[k] and not (before_id[j] and tid in before_id[j][3])
                for j in range(k)
            )
            near = [n for n in (after_id[k], None if used else before_id[k]) if n]
            # The parent's name supports the ID only if the name on its other side does not contradict it
            if any(tid in n[3] for n in near) or (near and all(is_own(tid, n) for n in near)) or k in listed:
                continue
            opens_line = not re.search(r"\w", line[:start])
            # In "SAM: T1003.002 - LSASS Memory: T1003.001" each ID follows its name
            named_before = not opens_line and re.search(r"[:=(]\W*$", line[:start])
            for label in near:
                if is_own(tid, label):
                    continue
                # "LSASS Memory dump" may be prose, unless an indicator points to that sibling technique
                sibling = any(i in expected and i.split(".")[0] == tid.split(".")[0] for i in label[3])
                after = label is after_id[k] and (sibling or _LABEL_END.match(line, label[1]))
                comma = "," in line[end:label[0]]
                before = label is before_id[k] and "," not in line[label[1]:start]
                if (after and (opens_line or not comma) and (label not in taken or not (comma or named_before))) or (
                    before and label not in taken
                ):
                    # A parent technique cited for one of its sub-techniques is less specific, not wrong
                    if tid not in {i.split(".")[0] for i in label[3]}:
                        found = wrong.setdefault(tid, [])
                        if label[3] not in found:
                            found.append(label[3])
                    break
    return wrong


def verify_and_annotate_attack_ids(
    answer: str,
    query: str,
    attack_map: dict[str, tuple[str, str]],
) -> tuple[str, list[str]]:
    """
    Deterministically audit every MITRE ATT&CK ID emitted by the LLM against official STIX.
    Catches sibling sub-technique mismatches (e.g., model writes 'T1003.002 — LSASS Memory'
    when STIX defines T1003.002 = 'Security Account Manager' and LSASS Memory = 'T1003.001'),
    and any other ID written next to the official name of a different technique.
    """
    warnings: list[str] = []
    cited_ids = sorted({m.upper() for m in TID_RE.findall(answer)})
    if not cited_ids:
        return answer, warnings

    # Build expected sibling hints from both query and answer text
    expected_from_text: set[str] = set()
    for pat, tids in INDICATOR_TO_ATTACK:
        if pat.search(query) or pat.search(answer):
            expected_from_text.update(tids)

    corrections: list[str] = []
    plain = re.sub(r"[*`]", "", answer)  # Markdown emphasis can split an official name
    mislabeled = _mislabeled_ids(plain, attack_map, expected_from_text)
    # The built-in fallback is a small subset: without the full STIX map, "not listed" does not mean "does not exist"
    has_full_map = len(attack_map) > len(BUILTIN_ATTACK)
    source = "Verified STIX correction" if has_full_map else "Correction from the local ATT&CK list"
    note = "" if has_full_map else " (offline fallback list)"
    for tid in cited_ids:
        for real_ids in mislabeled.get(tid, []):
            real = "/".join(sorted(real_ids))
            label, label_tac = attack_map[min(real_ids)]
            known = f" ({attack_map[tid][0]})" if tid in attack_map else ""
            is_a = (
                f"`{tid}` is officially *{attack_map[tid][0]}* (`{attack_map[tid][1]}`)"
                if known else f"`{tid}` is not *{label}*"
            )
            warnings.append(f"Mismatch: {tid}{known} -> corrected to {real} ({label}){note}")
            corrections.append(
                f"- **{source}:** {is_a}; the correct official ID for *{label}* is **`{real}`** (`{label_tac}`)."
            )
        if tid in mislabeled:
            continue
        if tid not in attack_map:
            if not has_full_map:
                warnings.append(f"Unverified ATT&CK ID {tid}{note}")
                continue
            warnings.append(f"Unknown ATT&CK ID {tid}")
            corrections.append(f"- `{tid}` does not exist in MITRE ATT&CK Enterprise STIX.")
            continue
        official_name, official_tac = attack_map[tid]
        # Check if an adjacent sub-technique under the SAME parent (e.g. T1003.*) is strongly indicated
        parent = tid.split(".")[0]
        siblings = [e for e in expected_from_text if e.startswith(parent + ".") and e != tid]
        if official_name.lower() in plain.lower() or tid in expected_from_text:
            continue
        for exp_id in sorted(siblings):
            # Trust an ID that is cited next to the expected one
            if exp_id not in cited_ids:
                exp_name, exp_tac = attack_map[exp_id]
                warnings.append(f"Mismatch: {tid} ({official_name}) -> corrected to {exp_id} ({exp_name}){note}")
                corrections.append(
                    f"- **{source}:** `{tid}` is officially *{official_name}* (`{official_tac}`); "
                    f"the correct official ID for *{exp_name}* is **`{exp_id}`** (`{exp_tac}`)."
                )

    if corrections:
        annotated = answer + "\n\n---\n**Deterministic MITRE ATT&CK STIX verifier:**\n" + "\n".join(corrections)
        return annotated, warnings
    return answer, warnings


def stix_badge(answer: str, query: str, warnings: list[str], attack_map: dict[str, tuple[str, str]]) -> str:
    """
    Result of the ATT&CK check as shown in the audit line of the chat. `answer` is the text of the model and
    `warnings` what verify_and_annotate_attack_ids returned for it.
    "OK" needs every ID to be supported: its official name is in the answer, or the question has an indicator of it.
    """
    cited = sorted({m.upper() for m in TID_RE.findall(answer)})
    if not cited:
        return " | STIX check: NO ATT&CK ID"
    plain = re.sub(r"[*`]", "", answer)
    asked = {tid for pat, tids in INDICATOR_TO_ATTACK if pat.search(query) for tid in tids}
    # A rule tagged with T1003 and T1003.001 needs no separate support for the parent technique
    asked |= {tid.split(".")[0] for tid in asked if tid in cited}
    corrected = [w for w in warnings if not w.startswith("Unverified")]
    unverified = [w for w in warnings if w.startswith("Unverified")]
    covered = {tid.upper() for w in corrected for tid in TID_RE.findall(w)}
    for tid in cited:
        if tid not in attack_map or tid in asked or tid in covered:
            continue
        name = attack_map[tid][0]
        if not re.search(rf"(?<!\w){re.escape(name)}(?!\w)", plain, re.I):
            unverified.append(f"{tid} is officially {name}")
    parts = [f"{kind}({'; '.join(found)})" for kind, found in (("CORRECTED", corrected), ("UNVERIFIED", unverified)) if found]
    return " | STIX check: " + (", ".join(parts) or "OK")
