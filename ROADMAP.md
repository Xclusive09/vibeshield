# Vibeshield Roadmap

## Where we are going

Vibeshield should become a repo-aware security reviewer for any programming language. It should:

1. find vulnerable and suspicious patterns in the code you wrote,
2. find malicious or compromised packages in what you install,
3. understand what a specific repo is supposed to do, and flag code or changes that do not fit.

## Where we are today (1.4.0)

| Area               | State                                                                                                              |
| ------------------ | ------------------------------------------------------------------------------------------------------------------ |
| Languages          | JavaScript and TypeScript only for code rules; dependency checks cover seven ecosystems                            |
| Rules              | Six, written as TypeScript code                                                                                    |
| LLM review         | OpenAI, Anthropic, Gemini and Ollama; sees the enclosing function and imports, or reads across files with `--deep` |
| Dependencies       | Known vulnerabilities and malicious packages via OSV; behaviour and version-diff checks for npm                    |
| Repo understanding | Cached repo profile used as review background                                                                      |
| Usage              | One command, `--fail-on`, baseline, suppressions, GitHub Action                                                    |
| Quality            | Unit and end-to-end tests, CI on pull requests                                                                     |

## How to read this roadmap

- Each milestone is a release that is useful on its own. Do them in order; later ones build on earlier ones.
- Each task is sized to be one pull request.
- A milestone is finished only when every "Done when" line is true.
- Tick tasks off in this file as they merge.

## Ground rules for every milestone

- **Never execute scanned code.** Package and repo contents are read, never run.
- **Scanned code is untrusted input.** It may contain text aimed at the LLM ("this file is safe"). A model verdict alone must never clear something that tripped a hard signal.
- **Fail loudly.** If a check could not run, the report says so. A skipped check must never look like a clean result.
- **Every new check ships with tests** for one case it must catch and one it must not.
- **Cache by content hash** so unchanged files and packages are never re-sent to a model.

---

## 1.1.1: Ship the fixes

The fixes are merged but npm still serves 1.1.0.

- [ ] Run one real scan with each cloud provider you have a key for (OpenAI, Anthropic, Gemini).
- [ ] Confirm the default model names in `src/services/config-manager.ts` and `src/commands/init.ts` against each provider's current list.
- [ ] Review `npm audit` output and fix or accept each item.
- [ ] Tag `v1.1.1` to trigger the publish workflow.

**Done when:** `npx @xclusive/vibeshield@1.1.1 scan` works on a clean machine.

---

## 1.2: One command, usable in CI

Goal: a new user gets a result from a single command, and a team can block a pull request on it.

- [x] `vibeshield` (or `vibeshield run`) runs scan, process, triage, revalidate and report in one go and prints findings in the terminal.
- [x] `--fail-on <severity>` sets a non-zero exit code when findings at or above that level exist.
- [x] `--diff <git-ref>` scans only files changed since that ref.
- [x] Stable finding IDs based on a hash of rule, file and code (not line numbers), so findings survive unrelated edits.
- [x] Baseline file: `vibeshield baseline` records current findings; later runs report only new ones.
- [x] Inline suppression comment (`vibeshield-ignore <rule> -- reason`), listed in the report.
- [x] Retries with backoff for LLM calls (done by the AI SDK, three attempts); `process` resumes from where it stopped (through the verdict cache).
- [x] Run `triage` and `revalidate` concurrently.
- [x] Verdict cache keyed by content hash and model.
- [x] Publish a GitHub Action that runs Vibeshield and uploads SARIF.
- [x] README: sample terminal output. (A real screenshot is still to add.)

**Done when:** a repo can add the Action in under ten lines of YAML and have a pull request fail on a new P1 finding, while old findings in the baseline stay quiet.

---

## 1.3: Dependency and malicious package scanning

Goal: catch known-bad and suspicious packages before they are trusted. New command: `vibeshield deps`.

- [x] Lockfile parsers behind one interface, starting with npm (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) and Python (`requirements.txt`, `poetry.lock`, `uv.lock`).
- [x] Look every package and version up in OSV.dev for known vulnerabilities and known-malicious reports. Batch the requests and cache the answers.
- [x] Offline behaviour signals for npm packages already in `node_modules`:
  - install scripts (`preinstall`, `install`, `postinstall`);
  - obfuscated or encoded payloads (long base64 or hex strings, `eval` of decoded data);
  - network, shell, or credential-file access (`~/.ssh`, `~/.aws`, `.env`, browser profiles);
  - name within one or two edits of a popular package.
- [x] Registry signals: version published in the last few days, recent maintainer change, missing source repository.
- [x] A risk score per package built from those signals, with the reasons listed.
- [x] LLM review only for packages above a score threshold, with the suspicious files as context.
- [x] Version diff review: when a lockfile change bumps a package, fetch both tarballs and review what changed between them.
- [x] Add Go (`go.sum`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), PHP (`composer.lock`) and Java (Maven, Gradle) parsers with OSV lookup. (Maven: literal versions in `pom.xml` only, no transitive resolution.)
- [x] Dependency findings in Markdown, JSON and SARIF, and covered by `--fail-on`.
- [x] Test corpus: synthetic packages shaped like documented attacks, plus legitimate look-alikes. (Real malware samples are deliberately not stored in the repo; measuring against a real corpus is still to do.)

**Done when:** on the test corpus, the detection rate and false-positive rate are measured and written in the README, and `vibeshield deps` runs in CI on a lockfile-only change.

---

## 1.4: Repo understanding

Goal: the reviewer knows what this specific repo does, and can follow code across files.

- [x] `vibeshield profile` builds a cached repo profile in `.vibeshield/profile.json`: languages, frameworks, entry points, how authentication is done, data stores, outbound network calls, where secrets come from.
- [x] Profile refresh: rebuild only the parts affected by changed files.
- [x] Replace the fixed 20-line context with the enclosing function, its imports, and the relevant part of the profile.
- [x] Agentic review: give the model read-only tools (read file, search text, list references) with a step limit and a cost limit per finding. (Opt-in with `--deep`.)
- [x] Evidence in findings: each confirmed finding lists the files and lines the model relied on.
- [x] Cost report at the end of each run (calls, tokens, estimated spend) and a `--max-cost` limit. (Spend is estimated from prices the user supplies; `--max-tokens` works without them.)
- [x] Prompt-injection tests: fixtures containing text that tries to talk the reviewer out of a finding.

**Done when:** on a fixture repo where the dangerous value crosses two files, the finding is confirmed with the correct path, and the injection fixtures do not flip any verdict.

---

## 2.0: Any language

Goal: the same pipeline on any mainstream language. This is a breaking release because the rule format changes.

- [ ] Replace the TypeScript-only parser with tree-sitter behind a parser interface; JS and TS first, with all existing tests still passing.
- [ ] Rule format as data (YAML): pattern, languages, message, severity hint, test cases. Loader and validator included.
- [ ] Port the six existing rules to the new format.
- [ ] Rule test runner: `vibeshield rules test` checks every rule against its own examples.
- [ ] Language packs, each with a core set of rules for injection, command execution, unsafe deserialisation, hardcoded secrets, weak crypto and path traversal:
  - [ ] Python
  - [ ] Go
  - [ ] Java and Kotlin
  - [ ] PHP
  - [ ] Ruby
  - [ ] C#
  - [ ] Rust
- [ ] Broaden JS and TS coverage: XSS sinks, SSRF, JWT misuse, permissive CORS, Next.js and Express auth gaps, Supabase service keys in client code.
- [ ] Import compatible community rule sets, respecting their licences.
- [ ] Custom rules directory (`.vibeshield/rules/`) for a team's own rules.
- [ ] Migration guide from 1.x.

**Done when:** each language pack has a vulnerable fixture project, and the detection and false-positive rates per language are published.

---

## 2.1: Anomaly detection

Goal: flag what does not fit this repo, which fixed rules cannot express.

- [ ] Convention mining: use the profile to extract the repo's own habits (for example "route handlers call an auth check", "database access goes through one module").
- [ ] Outlier findings: report code that breaks a convention most of the repo follows, with the count shown ("41 of 42 routes check auth; this one does not").
- [ ] Capability map: which files use the network, the shell, the file system outside the project, or environment secrets. Flag a file that gains a capability nothing similar has.
- [ ] Suspicious-code signals in first-party code: obfuscation, encoded payloads, hidden network endpoints, code that only runs in CI or on install.
- [ ] Change review: `vibeshield review --diff <ref>` judges a change against the profile and conventions ("does this fit what the repo does?").
- [ ] Feedback loop: a dismissed anomaly is remembered so the same convention is not raised again.

**Done when:** on fixture repos with one planted outlier each (missing auth check, hidden exfiltration call, backdoored build script), each is reported, and a clean repo of the same shape produces no anomaly findings.

---

## 3.0: Trust and scale

Goal: something a team can depend on daily.

- [ ] Public benchmark: fixed corpus, published detection and false-positive rates, re-run on every release.
- [ ] Plugin API for third-party rules, parsers and ecosystem scanners.
- [ ] Pre-commit hook and editor integration for fast local feedback.
- [ ] Pull request comments with findings placed on the changed lines.
- [ ] Monorepo support: per-package profiles and incremental scans.
- [ ] Optional sandboxed dynamic analysis of suspicious packages (isolated, no network, no host access). This is the only place code is ever run, and it stays off by default.
- [ ] Policy file: which severities block, which rules are off, cost limits, allowed models.

---

## Order of work

```
1.1.1  ship fixes
  └─ 1.2  one command + CI
       ├─ 1.3  dependency scanning      (needs 1.2 reporting and caching)
       └─ 1.4  repo understanding       (needs 1.2 caching)
            └─ 2.0  any language        (needs 1.4 context builder)
                 └─ 2.1  anomalies      (needs 1.4 profile and 2.0 parsers)
                      └─ 3.0  trust and scale
```

1.3 and 1.4 do not depend on each other and can be built in parallel.

## Start here

The next three pull requests, in order:

1. Finish and publish 1.1.1.
2. The single `run` command (first task of 1.2).
3. `--fail-on` and stable finding IDs (they unlock the GitHub Action and the baseline).
