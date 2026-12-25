# Vibeshield

[![npm version](https://img.shields.io/npm/v/@xclusive/vibeshield?label=npm)](https://www.npmjs.com/package/@xclusive/vibeshield)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)

Vulnerability-as-a-Service is becoming the default failure mode of AI-assisted coding: teams ship faster, but insecure patterns are now introduced and merged at machine speed. Vibeshield closes that gap with a highly cost-effective hybrid scanner that runs local AST filtering first and escalates only high-signal code paths to LLM review.

## Architecture Overview

Vibeshield uses a two-stage pipeline to optimize both cost and accuracy:

1. AST static scan (local-first)

- Runs fast local analysis across your project.
- Flags candidate code paths that match security-sensitive patterns.

2. LLM security audit (targeted)

- Sends only candidate snippets and context for deep semantic analysis.
- Produces actionable findings, severity triage, revalidation, and reports.

## Quick Start

The package is published under a scope, so always use the full name `@xclusive/vibeshield`, not `vibeshield`.

```bash
npm install -g @xclusive/vibeshield
vibeshield init
```

Or run it without installing by prefixing each command with `npx @xclusive/vibeshield`, for example `npx @xclusive/vibeshield init`.

Then run it from your project root:

```bash
vibeshield               # scan, review, triage, revalidate and report in one go
vibeshield run ./backend # same, for a specific directory
```

Findings are printed in the terminal and written as Markdown, JSON and SARIF. If the local scan finds nothing, no LLM call is made.

Each stage can also be run on its own; every stage reads the previous stage's output:

```bash
vibeshield scan          # local AST scan, no LLM calls
vibeshield process       # LLM reviews each candidate
vibeshield triage        # assign severity (P0/P1/P2/LOW)
vibeshield revalidate    # second opinion to cut false positives
vibeshield report        # write Markdown, JSON and SARIF
```

Reports are written to `.vibeshield/data/<project-id>/`. Add `.vibeshield/` to your `.gitignore`: the state files contain snippets of your code.

The interactive init command guides you through:

- Provider selection
- API key or endpoint setup
- Model selection
- Concurrency preferences

Supported providers:

- OpenAI
- Anthropic
- Gemini
- Ollama

## Using it in CI

`run` is built to gate pull requests:

```bash
vibeshield run --fail-on P1          # exit 2 if a new P0 or P1 finding exists
vibeshield run --diff origin/main    # only scan files changed since main
```

Exit codes:

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| 0    | Finished, and nothing broke the `--fail-on` threshold                    |
| 1    | The tool could not do its job (bad configuration, every LLM call failed) |
| 2    | Finished, but failed the `--fail-on` threshold                           |

`--fail-on` also fails when a candidate could not be reviewed (for example the LLM call errored): an unreviewed site is not a clean one.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  vibeshield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Xclusive09/vibeshield@main
        with:
          provider: gemini
          api-key: ${{ secrets.GEMINI_API_KEY }}
          fail-on: P1
```

The action writes the report to the job summary and uploads SARIF to GitHub code scanning. Add `diff: origin/main` (with `fetch-depth: 0` on checkout) to scan only changed files.

### Adopting it on an existing codebase

Record today's findings as known, commit the file, and from then on only new findings count:

```bash
vibeshield run
vibeshield baseline      # writes .vibeshield-baseline.json; commit it
```

Baselined findings stay in every report, marked as known, but never fail a run. Findings are identified by a hash of the rule, the file path and the flagged code, not the line number, so they stay matched when unrelated lines move.

### Silencing a single site

Put a comment on the flagged line, or alone on the line above it:

```ts
// vibeshield-ignore raw-sql -- table name comes from a fixed allow-list
db.query(`select * from ${table}`);
```

Leave the rule name out (or use `all`) to silence every rule on that line. Suppressed sites are never sent to the LLM, and they are listed in every report with the reason given, so a suppression cannot hide quietly.

### Cost

LLM answers are cached in `.vibeshield/cache/` by provider, model and exact prompt. Re-running on unchanged code makes no LLM calls, and an interrupted run picks up where it stopped. Use `--no-cache` to ask again. Each run prints how many calls it made and how many tokens it used.

### Sample output

An illustrative run:

```text
✔ Scan: 3 candidate site(s) in 2 file(s), 6 rules, 41 file(s) scanned
✔ Review: 2 suspect(s), 1 false positive(s)
✔ Triage: P0 1, P2 1
✔ Revalidate: 2 confirmed, 0 more dismissed

Findings
  P0   raw-sql              src/users/repo.ts:42  9c1f0a7d2b6e4f31
       The id parameter comes straight from the request and is interpolated into the query.
  P2   insecure-random      src/auth/reset.ts:17  5e0b8d3a1c7f9e22
       Math.random() is used to build a password reset token.

Summary: 2 confirmed (P0 1, P2 1), 1 dismissed as false positive, 0 not reviewed
LLM: 7 call(s), 0 answered from cache, 5210 input and 880 output tokens

Reports:
  .vibeshield/data/3f9a1c2b7d10/report.md
  .vibeshield/data/3f9a1c2b7d10/report.json
  .vibeshield/data/3f9a1c2b7d10/report.sarif.json
```

## CLI Commands Reference

| Command    | Description                                                               |
| ---------- | ------------------------------------------------------------------------- |
| init       | Interactive setup for provider, model, API key, base URL, and concurrency |
| scan       | Local AST scan to produce candidate vulnerability sites                   |
| process    | LLM investigation of candidates                                           |
| triage     | Severity classification of suspect findings                               |
| revalidate | Secondary review to reduce false positives                                |
| report     | Export Markdown, JSON, and SARIF reports                                  |

## Local / Privacy-First Mode

You can run Vibeshield 100% locally with Ollama and local models, free of charge:

```bash
ollama serve
vibeshield init
# choose provider: Ollama
# set base URL, usually http://localhost:11434
```

In local mode, your code stays on your machine and no paid cloud API is required.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for development setup, branch strategy, and pull request standards.

## Security

Please report vulnerabilities privately. See [SECURITY.md](./SECURITY.md).

## License

MIT. See [LICENSE](./LICENSE).
