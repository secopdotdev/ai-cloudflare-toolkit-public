# ai-cloudflare-toolkit: Python CLI `cft` and package for live Cloudflare infrastructure

## Principles and safety limits
- Never pass a Cloudflare API token as the value of the `--token` flag. Use `--token-stdin` (piped) or the configured credential store. The code only warns (`src/cloudflare_toolkit/_token_input.py`), so this rule is yours to keep.

## Commands (every change)
- Test: `pytest tests/`; one noun: `pytest tests/test_cli_dns.py -q` (`tests/test_cli_<noun>.py`, where it exists)
- Lint: `ruff check src tests`
- Type check: `pyright src tests`
- CLI map: `cft --help`, then `cft <noun> --help` (form `cft <noun> <verb>`); do not keep a hand-copied table here.

## Layout
- `src/cloudflare_toolkit/`: package and CLI
- `tests/`, `examples/`: tests and runnable recipes
- `docs/`: guides

## Pointers
- Before running any `cft` command that writes: read `AGENTS.md`.
