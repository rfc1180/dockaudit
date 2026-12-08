# dockaudit

[![CI](https://github.com/rfc1180/dockaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/dockaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fast, zero-dependency offline static security & best-practice linter for **Dockerfile** and **docker-compose.yml**.

## Why

Dockerfiles and compose stacks often slip into production with `:latest` base images, root containers, `curl | sh` installers, hardcoded secrets, or `privileged: true`. `dockaudit` catches these issues offline in milliseconds with zero external dependencies—ideal for pre-commit hooks and CI pipelines.

## Checks

| Rule | Severity | Target | What it catches |
| --- | --- | --- | --- |
| `DA001` | HIGH | Dockerfile | Unpinned base image (`:latest` or missing tag/digest) |
| `DA002` | HIGH | Dockerfile | Missing non-root `USER` in final stage |
| `DA003` | HIGH | Dockerfile | Piped remote script (`curl`/`wget ... \| sh`) in `RUN` |
| `DA004` | HIGH | Dockerfile | Hardcoded secrets in `ENV` or `ARG` |
| `DA005` | MEDIUM | Dockerfile | `ADD` used for remote URLs or non-archive local files |
| `DA006` | MEDIUM | Dockerfile | `apt-get install` without `rm -rf /var/lib/apt/lists/*` |
| `DA101` | HIGH | Compose | `privileged: true` container |
| `DA102` | MEDIUM | Compose | Wildcard `0.0.0.0:...` port binding |
| `DA103` | MEDIUM | Compose | Unpinned `:latest` or untagged service image |
| `DA104` | HIGH | Compose | Hardcoded secret in service `environment` |
| `DA105` | HIGH | Compose | Host `/var/run/docker.sock` volume mount |

## Install

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/dockaudit.git dockaudit --help

# Or install permanently
pip install git+https://github.com/rfc1180/dockaudit.git@v0.1.0
```

Zero runtime dependencies. Requires Python 3.9+.

## Usage

```bash
# Audit Dockerfile and docker-compose.yml in current directory
dockaudit .

# Fail CI on any finding (including MEDIUM) and output JSON
dockaudit Dockerfile docker-compose.yml --strict --json

# Ignore a specific rule
dockaudit Dockerfile --ignore-rule DA006
```

## Options

| Flag | Description |
| --- | --- |
| `paths` | Files or directories to scan (default: `.`) |
| `--json` | Emit machine-readable JSON report |
| `--strict` | Exit with code `1` on any finding (default exits `1` on `HIGH` findings) |
| `--ignore-rule RULE_ID` | Suppress a rule ID (repeatable) |
| `--version` | Print installed version |

## Related

- [envguard](https://github.com/rfc1180/envguard) — `.env` validator & secret-leak catcher
- [certwatch](https://github.com/rfc1180/certwatch) — bulk TLS/SSL certificate & expiry monitor

## License

MIT
