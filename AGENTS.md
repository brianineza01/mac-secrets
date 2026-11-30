# Agent notes

## CLI docs

When you add, rename or remove a command or flag, update the man page
(`docs/mac-secrets.1`, mdoc; check with `mandoc -Tlint`) and, if agents would
use it, the skill in `skills/mac-secrets/SKILL.md`. `TestManPageCoversCommandTree`
fails when a command or flag is missing from the man page.

## Web UI (`ui/`)

The web UI is a React 19 + Vite app in `ui/` built with ui-sdk. `npm run build`
(or `make ui` from the repo root) writes it to `internal/web/dist`, which the Go
binary embeds; commit the rebuilt `dist/` with any `ui/` change. The server's
CSP forbids inline scripts and `<style>` tags.

Before using ui-sdk, follow the ui-sdk skill if it's installed
(`.agents/skills/ui-sdk`), and read `ui/node_modules/@ui-sdk/react/docs/llms.txt`.
To build a new component, also search `ui/node_modules/@ui-sdk/react/docs/core.md`
by heading, and read `rendering.md` next to it.
