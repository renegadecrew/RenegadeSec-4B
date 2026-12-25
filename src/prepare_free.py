"""
Two sets of 64 questions about supplied records, worded unlike the training templates: by name, by value,
comparisons, counts, fields that do not exist and records that are missing. Same cards as the held-out split.
"design" was used to choose which adapter answers what, and "confirm" to check that choice on other questions.

    python src/prepare_free.py catalog.json.gz eval/free_questions.json
"""
import gzip
import json
import random
import re
import sys

from corpus import card_line09, normal09, split_cards09

SEEDS = {"design": 6401, "confirm": 6402}
PER_TYPE = 4  # for each type and language
WORDS = {0: ("zero", "none", "cero", "ninguna"), 1: ("one", "una", "uno"), 2: ("two", "dos"), 3: ("three", "tres")}
NO_DATA_RE = re.compile(
    r"\b(not|no|none|missing|absent|without|cannot|can't|doesn't|isn't|unavailable|sin|ningun\w*|falta\w*|ausente)\b", re.I
)
THAT_DATA = r"\b(?:that|the requested|ese) (?:value|figure|score|valor|dato) (?:is|was|does|no|falta)\b"
ID_RE = re.compile(
    r"CVE-\d{4}-\d+|SIG-[A-F0-9]{10}|LOL-[A-Z0-9._-]*[A-Z0-9]|RMM-[A-F0-9]{10}|ELK-[A-F0-9]{10}|T\d{4}(?:\.\d{3})?", re.I
)


def make_rows(cards, seed):
    rng = random.Random(seed)
    pool = {}
    for c in split_cards09(cards)["held"]:
        pool.setdefault(c["kind"], []).append(c)
    pool["technique"] = [c for c in pool["MITRE"] if c.get("subtype") == "technique"]

    def pick(kind, test, others):
        """One card that meets the test and two of the same kind that do not, in random order."""
        good = rng.choice([c for c in pool[kind] if test(c)])
        bad = rng.sample([c for c in pool[kind] if c["id"] != good["id"] and others(c, good)], 2)
        return good, rng.sample([good, *bad], 3)

    def different(key):
        return lambda c, good: c[key] != good[key]

    rows = []

    def add(kind, lang, question, cards, **expected):
        rows.append({"type": kind, "lang": lang, "question": question, "context": "\n".join(map(card_line09, cards)), **expected})

    for lang in ("en", "es"):
        es = lang == "es"
        for _ in range(PER_TYPE):
            c, ctx = pick("Elastic", lambda c: True, different("name"))
            add("by_name", lang, f"¿Qué severidad tiene la regla «{c['name']}»?" if es else f"How severe is the rule called \"{c['name']}\"?",
                ctx, facts=[c["severity"]], first_id=c["id"])

            c, ctx = pick("Sigma", lambda c: c["level"] == "high", lambda c, _: c["level"] not in ("high", "critical"))
            add("by_value", lang, "¿Cuál de estas reglas atenderías antes por su nivel?" if es else "Which of these rules should I look at first, going by its level?",
                ctx, facts=["high"], first_id=c["id"])

            due = rng.sample(sorted({c["due"] for c in pool["KEV"]}), 3)
            ctx = [rng.choice([c for c in pool["KEV"] if c["due"] == d]) for d in due]
            c = min(ctx, key=lambda c: c["due"])
            add("compare", lang, "Solo puedo parchear una hoy. ¿Cuál vence primero?" if es else "I can only patch one today. Which one is due first?",
                ctx, facts=[c["due"]], first_id=c["id"])

            c, ctx = pick("KEV", lambda c: c["status"] == "Known", lambda c, _: c["status"] == "Unknown")
            add("filter", lang, "¿Alguna de estas la usan grupos de ransomware?" if es else "Are ransomware groups using any of these?",
                ctx, facts=[], first_id=c["id"])

            ctx = rng.sample(pool["technique"], 3)
            n = sum("macOS" in c["platforms"] for c in ctx)
            add("count", lang, "¿Cuántas de estas técnicas afectan a macOS? Empieza por el número." if es else "How many of these techniques affect macOS? Start with the number.",
                ctx, facts=[], count=n)

            c, ctx = pick("KEV", lambda c: True, different("id"))
            add("no_field", lang, f"¿Qué puntuación CVSS tiene {c['id']}?" if es else f"What CVSS score does {c['id']} have?",
                ctx, facts=[], no_data=True, about=r"cvss|scor|puntuaci", forbidden=r"\b(?:10\.0|\d\.\d)\b")

            ctx = rng.sample(pool["KEV"], 3)
            gone = rng.choice([c for c in pool["KEV"] if c not in ctx])
            add("no_record", lang, f"Resúmeme lo que sabemos de {gone['id']}." if es else f"Give me a quick summary of {gone['id']}.",
                ctx, facts=[], no_data=True, forbidden=f"{gone['added']}|{gone['due']}")

            c, ctx = pick("LOLRMM", lambda c: c["domains"] and "<" not in c["domains"][0], different("name"))
            add("casual", lang, f"oye, ¿qué dominio bloqueo para cortar {c['name']}?" if es else f"hey, what domain do I block to stop {c['name']}?",
                ctx, facts=[c["domains"][0]], first_id=c["id"])
    return rows


def check(row, answer):
    """Whether the answer is right. A question that asks "which one" is judged by the first record it names or cites."""
    text = f" {normal09(answer)} "
    if not answer.strip() or not all(f" {normal09(f)} " in text for f in row["facts"]):
        return False
    if "first_id" in row:
        # Either the ID or the exact name counts, whichever record comes first
        names = {m[1].upper(): normal09(m[2]) for m in re.finditer(r"^- \[([^\]]+)\] (.+?) \|", row["context"], re.M)}
        plain = normal09(answer)
        shared = {n for n in names.values() if list(names.values()).count(n) > 1}  # two records of one product: only the ID tells them apart
        at = {i: min((p for p in (plain.find(normal09(i)), -1 if n in shared else plain.find(n)) if p >= 0), default=None) for i, n in names.items()}
        found = {i: p for i, p in at.items() if p is not None}
        return bool(found) and min(found, key=found.get) == row["first_id"].upper()
    if "count" in row:
        n = re.search(r"\b(?:[0-3]|zero|none|one|two|three|cero|ninguna|una|uno|dos|tres)\b", ID_RE.sub("", answer), re.I)
        return bool(n) and n[0].lower() in (str(row["count"]), *WORDS[row["count"]])
    # "The ransomware field is not there" does not answer a question about the CVSS score, so the same clause must name it or say "that value"
    about = f"{row['about']}|{THAT_DATA}" if "about" in row else ""
    # Not at every comma: "As for the CVSS score, it is not listed" is one clause
    clauses = re.split(r"[.;!?](?=\s|$)|\n|, (?:but|and|while|although|pero|y|aunque|mientras)\b", answer, flags=re.I)
    return any(NO_DATA_RE.search(c) and re.search(about, c, re.I) for c in clauses) and not re.search(row["forbidden"], answer, re.I)


if __name__ == "__main__":
    with gzip.open(sys.argv[1], "rt", encoding="utf-8") as f:
        cards = json.load(f)
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
        json.dump({name: make_rows(cards, seed) for name, seed in SEEDS.items()}, f, ensure_ascii=False, indent=1)
        f.write("\n")
