# Env & Secret Drift Guard CLI (`env-drift-guard`)

Zero-dependency CLI that catches `.env` / `.env.example` drift, undocumented or unused environment variables across Python and JS/TS repositories, and accidental live secret leaks before CI or deploy fails.

## Installation
```bash
pip install .
```

Or download the ready-to-use release archive (`env-drift-guard.zip`) from the [GitHub Releases](https://github.com/gene42889/env-drift-guard/releases) page.

## Quick Start
```bash
# Audit current repository against .env and .env.example
env-drift-guard check --root . --env .env --example .env.example --strict

# Output JSON for CI pipelines
env-drift-guard check --root . --format json --strict

# Generate a sanitized .env.example from .env (preserves comments, redacts secrets)
env-drift-guard sync-example --env .env --output .env.example
```

## Checks Performed
1. **Missing in `.env`**: Keys defined in `.env.example` or referenced in source code (`os.environ`, `os.getenv`, `process.env`, `import.meta.env`) that are absent from `.env`.
2. **Undocumented in `.env.example`**: Keys present in `.env` or referenced in code that are missing from `.env.example`.
3. **Unused keys**: Keys declared in `.env.example` or `.env` with no matching source-code reference.
4. **Duplicate keys**: Repeated declarations inside the same env file.
5. **Secret leaks in `.env.example`**: High-risk token prefixes (`AKIA...`, `ghp_`, `github_pat_`, `sk_live_`, `AIza...`, `xoxb-`, private key headers) and suspiciously high-entropy non-placeholder values.

## Testing
```bash
pytest
```

## Sponsor & Pro Support (Base USDC)
This tool is released as open-core software under the MIT License.

If `env-drift-guard` catches leaked credentials or config drift in your pipelines, or if you want **Pro Support / Team License ($19.00)** (custom secret detectors, monorepo presets, and CI/pre-commit support):

- **Network**: Base (Ethereum L2)
- **Token**: USDC (or ETH)
- **Wallet Address**: `0x55C8eA30A6bd6175A73d74EB5FacD115A758d4a0`

Open an issue on this repository with your transaction hash for priority Pro support.
