# Contributing

Thanks for helping improve RenegadeSec-4B. The project language is English: write code, issues, pull requests and commits in English.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). If you found a vulnerability, do not open an issue: follow [SECURITY.md](SECURITY.md).

## Where the project is going

RenegadeSec aims to be a **deterministic** security assistant, in the style of Wazuh: data is normalized, rules decide, and every result can be explained and repeated. The model writes and explains; it does not decide.

A change fits if it respects these principles:

1. **Decision.** A verdict, ID, severity or validation comes from code, rules or catalogs, never from the model's text alone.
2. **Repeatable.** The same input, with the same rule and catalog versions, gives the same result.
3. **Traceable.** It is possible to tell which rule applied, on what evidence and with which version of the source.
4. **Three states.** Correct, incorrect and unverified are different. Missing data is neither correct nor incorrect.
5. **Visible failure.** A network, read or format error is reported.

In the verifiers, the worst failure is accepting a wrong answer. The second worst is correcting a right one.

## Before you start

- Check whether an issue or pull request already covers the same topic.
- For a small fix, open the pull request directly. For a new feature or a large change, open an issue first.
- The [`good first issue`](https://github.com/renegadecrew/RenegadeSec-4B/labels/good%20first%20issue) and [`help wanted`](https://github.com/renegadecrew/RenegadeSec-4B/labels/help%20wanted) labels mark open tasks.

## Set up the environment

The verifiers need neither a GPU nor the model:

```bash
git clone https://github.com/renegadecrew/RenegadeSec-4B.git
cd RenegadeSec-4B
pip install pytest pyyaml
pytest tests
```

The full application also needs `transformers peft accelerate gradio`, and a GPU is recommended:

```bash
python app/renegadesec_chat.py
```

## Where things are

| Path | Contents |
|---|---|
| `app/verifiers.py` | Rule engine: ATT&CK, records, Sigma and the PowerShell decoder |
| `app/renegadesec_chat.py` | Data retrieval, model and interface |
| `tests/` | Tests of the verifiers, the chat and the published figures |
| `src/` | Dataset generation |
| `eval/` | Metrics, evaluation questions, answers and published results |

## Rules for changes

- **Verifiers:** every rule needs one test that triggers it and a similar one that does not. A fix needs a test that fails without it. Compare the full result.
- **Tests:** no network, no model download, and no dependence on time or order.
- **Metrics:** `src/metrics.py` and `eval/metrics.py` must be identical.
- **README figures:** they must match the files in `eval/`. If you change the scoring, regenerate the affected results. `tests/test_figures.py` grades the stored answers again and compares them with the scores and with the figures marked in the README.
- **Data:** use fixed seeds and sources pinned to a commit. Evaluation data never enters training.
- **New sources:** state their license in the pull request and add it to [NOTICE](NOTICE).
- Do not commit keys, personal data or executable malware samples.

## Open the pull request

1. Create a branch from `main` and keep one topic per pull request.
2. Use a short title with a prefix: `fix(verifiers): …`, `feat(chat): …`, `docs: …`, `ci: …`.
3. Explain what changes, how you tested it and what limits remain. Do not say a test passes if you did not run it.

After that:

- GitHub Actions runs the tests. If you are not a collaborator, someone from the project must authorize the run.
- CodeRabbit leaves an automatic review and adds labels. It is an aid: if a comment does not apply, reply with the reason.
- `main` is protected. Every merge needs the approval of [`DevCop95`](https://github.com/DevCop95), passing tests and resolved conversations.

## License of contributions

Unless you state otherwise, what you submit is released under the project's [Apache 2.0 license](LICENSE), as set out in its section 5.
