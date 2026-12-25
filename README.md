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
