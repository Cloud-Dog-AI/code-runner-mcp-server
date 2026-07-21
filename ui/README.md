# Web UI (SPA)

The code-runner web UI is a single-page application built from the
`apps/code-runner` monorepo package and published as a separate front-end
artefact. The compiled SPA is synced into `ui/dist/` at image-assembly time for
internal and preprod builds.

The public / boundary image does **not** bundle the compiled SPA: this
directory is intentionally empty in the public source payload. The server
detects a missing `ui/dist/` and continues to serve the API, MCP and A2A
surfaces normally; UI routes return `503` until a built SPA is present.

To provide the UI in your own build, place the compiled SPA (an `index.html`
plus an `assets/` directory) under `ui/dist/` before building the image.
