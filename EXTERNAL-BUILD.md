---
template-id: T-EXT
template-version: 1.0
applies-to: EXTERNAL-BUILD.md
registry: service
required: must-have
when-applicable: ""
template-last-updated: 2026-06-12
template-owner: platform-standards

project: code-runner-mcp-server
doc-last-updated: 2026-06-12
doc-git-commit: 12c7d8af501871a0bf56765baa29ce78578d3f2f
doc-git-branch: main
doc-source-shas: []
doc-age-policy: 90d
doc-conformance-stamp: 2026-06-12T12:00:00Z
---

# code-runner-mcp-server — EXTERNAL-BUILD

> **Template version:** T-EXT v1.0 — public-facing build instructions. NO internal hostnames, NO vault paths with values, NO internal PyPI URLs.

## 1. Audience
External users / customer engineers building this service from public sources.

## 2. Prerequisites
- Python <ver>, Docker <ver>
- Public PyPI access
- Public Gitea boundary access (for Cloud-Dog public packages)

## 3. Build

```bash
git clone <public-repo-url>
cd <project>
./docker-build.sh --variant public
```

## 4. Configure
Reference [docs/ENV-REFERENCE.md](docs/ENV-REFERENCE.md). Use Vault placeholders ${VAULT_PATH} only.

## 5. Run
```bash
docker run -p <port>:<port> --env-file .env <image>
```

## 6. Cross-references
- [docs/PARAMETERS.md](docs/PARAMETERS.md)
- [LICENSE](LICENSE), [NOTICE](NOTICE)

## 7. Project-specific notes
