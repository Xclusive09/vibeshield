# Contributing to Vibeshield

Thank you for your interest in Vibeshield. We welcome first-time contributors, maintainers, AppSec engineers, and anyone interested in building better secure-by-default tooling.

## Development Setup

1. Clone the repository and install dependencies:

```bash
npm install
```

2. Build the project:

```bash
npm run build
```

3. Link the CLI for local testing:

```bash
npm link
```

You can now run the local CLI with `vibeshield --help`.

4. Run the tests (needs Node 22.12 or newer):

```bash
npm test
```

`npm test` builds first, then runs the unit tests and the end-to-end tests. The end-to-end tests talk to a local stub server, so no API key is needed. Every new check needs one test for a case it must catch and one for a case it must not.

## Code Style

This project uses ESLint and Prettier.

- Format all code with Prettier.
- Keep lint warnings/errors at zero.
- Follow existing TypeScript conventions and naming patterns.

Useful commands:

```bash
npm run format
npm run format:check
npm run lint
npm run lint:fix
npm run typecheck
```

## Git Workflow

Use short-lived feature branches and Conventional Commits.

Branch naming:

- `feature/<short-description>`
- `bugfix/<short-description>`
- `docs/<short-description>`

Commit format:

- `feat(scope): add x`
- `fix(scope): resolve y`
- `docs(scope): update z`

## Pull Request Process

Before opening a PR:

1. Rebase or sync with the latest main branch.
2. Ensure lint, typecheck, and build pass locally.
3. Update docs when behavior or UX changes.
4. Keep PR scope focused and easy to review.

When submitting:

1. Use the PR template.
2. Explain what changed and why.
3. Link related issues (for example: `Closes #12`).
4. Include exact validation steps.
5. Wait for maintainer review and address feedback.

## Community Conduct

By participating, you agree to follow [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md).

## License

By contributing code or documentation, you agree that your contributions are licensed under the MIT License.
