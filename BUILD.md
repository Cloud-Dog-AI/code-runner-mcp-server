---
template-id: T-BLR
template-version: 1.0
applies-to: BUILD.md
project: code-runner-mcp-server
doc-last-updated: 2026-06-18T00:00:00Z
doc-git-commit: e43ef71e44e408afc43dce7d59fb972a90053c2c
doc-git-branch: main
doc-age-policy: 90d
doc-conformance-stamp: 2026-06-18T00:00:00Z
---

# code-runner-mcp-server — Build

## Docker build

```bash
./docker-build.sh [version]   # default version: latest
# builds cloud-dog/code-runner-mcp-server:<version>
```

The build uses a BuildKit secret mount for private PyPI auth (credentials never
enter image layers). When a private index is used, PyPI credentials are supplied
via the `PYPI_USERNAME`/`PYPI_PASSWORD` environment variables.

## Publication test tag isolation (W28A-831)

`docker-build.sh` honours `PUBLICATION_TAG_SUFFIX` for building isolated
publication **test** images that never collide with dev/preprod/release tags
(default unset ⇒ behaviour unchanged):

```bash
PUBLICATION_TAG_SUFFIX=gitea-test ./docker-build.sh <version>
# builds cloud-dog/code-runner-mcp-server:<version>-gitea-test; internal registry tag is skipped
```

- Preview only: `PUBLICATION_DRY_RUN=1 PUBLICATION_TAG_SUFFIX=gitea-test ./docker-build.sh <version>`
- Cleanup: `cdci/scripts/publication-test-cleanup.sh gitea-test`
- Full reference: `cdci/docs/PUBLICATION-TAG-ISOLATION.md`
