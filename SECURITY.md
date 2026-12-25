# Security policy

## Supported versions

Fixes go to the `main` branch and the latest published version, `v1.0`.

## How to report a vulnerability

**Do not open a public issue or pull request.** Use [GitHub's private report](https://github.com/renegadecrew/RenegadeSec-4B/security/advisories/new).

Include, if you can:

- The affected commit or version.
- The exact input or steps to reproduce it.
- The result you get and its impact.

Do not include personal data, real credentials or third-party information.

This is a volunteer project and it does not guarantee a response time. When a fix is ready, it is published with credit to the reporter if they want it.

## What counts as a vulnerability

- Code execution or file access through the application, the verifiers or the scripts.
- Execution of content that the PowerShell decoder should only show as text.
- An input that hangs the application with little effort, for example through a regular expression.
- Prompt injection, from the user or from retrieved records, that overrides the system rules or the verifiers.
- Exposure of keys, tokens or other people's data.

## What belongs in a regular issue

- A wrongly corrected ATT&CK ID, a wrongly validated Sigma rule or an inaccurate model answer. Use the **Wrong verdict** template.
- Errors in external sources such as SigmaHQ or MITRE. Report them to their own project.

## Responsible use

RenegadeSec is a tool for defense and learning. Review every rule and every result before using it in production.
