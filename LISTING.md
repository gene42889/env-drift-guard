# Env & Secret Drift Guard CLI

**Catch missing env vars, stale `.env.example` files, and leaked credentials before your deploy breaks.**

Price: $19.00

Target Audience: Python, Node.js, and full-stack developers, DevOps engineers, and teams running CI/CD pipelines.

## Why Teams Buy This
- **Zero runtime dependencies**: Pure Python stdlib (`>=3.10`) — drops straight into GitHub Actions, pre-commit hooks, or local workflows without bloating images.
- **Cross-stack code scanning**: Uses Python `ast` (never fooled by comments) plus JS/TS `process.env` / `import.meta.env` extraction.
- **Secret-leak protection**: Flags AWS, GitHub, Stripe, Slack, Google/Gemini, and PEM keys accidentally left inside `.env.example`.
- **One-command sanitization**: `sync-example` regenerates a clean `.env.example` preserving section comments while stripping sensitive values.
- **CI-ready**: Supports `--format text|json`, `--strict`, custom ignore patterns, and exit codes.

## Included in the Bundle
- Full `env_drift_guard` Python package (`pyproject.toml` + CLI entrypoint)
- Complete `pytest` verification suite (`tests/test_tool.py`)
- Documentation (`README.md`)
