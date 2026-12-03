
# GitHub release branches (DO NOT DELETE)

`main` is the **development monorepo** (`@better-auth/root`). It is **not** an installable package tip for npm/git consumers.

These branches are **packaging artifacts** produced by `.github/workflows/release-branch.yml` (`publish-release-branch.mjs`). Each tip is a standalone package root with `dist/` + `package.json`:

| Consumer dependency | Install tip (keep forever) |
| --- | --- |
| `better-auth` | `github:2keyapp/better-auth#release` |
| `@2key/auth-native` | `github:2keyapp/better-auth#release-native` |
| `@better-auth/scim` | `github:2keyapp/better-auth#release-scim` |

Internal dependencies of those packages get their own tips, and the packed
`package.json` points at them instead of npm (npm's copies are upstream builds
of a different source: missing exports, missing fork fixes):

| Package | Install tip (keep forever) |
| --- | --- |
| `@better-auth/core` | `github:2keyapp/better-auth#release-core` |
| `@better-auth/telemetry` | `github:2keyapp/better-auth#release-telemetry` |
| `@better-auth/{drizzle,kysely,memory,mongo,prisma}-adapter` | `github:2keyapp/better-auth#release-<name>-adapter` |

The publish script refuses to release a package whose runtime dependencies name
a workspace package that has no tip (`.github/scripts/release-deps.mjs`). Add
it to `.github/release-branch.config.json`, before the packages that use it.
Consumers should not pin those internal packages themselves (no `overrides`).

**Never delete** any `release*` branch listed above. Deleting them breaks every consumer that pins those refs (including `2key-billing`). Pinning `#main` also breaks installs because the monorepo root has no published `dist/` layout.

To refresh tips: run **Publish release branch** (`workflow_dispatch`, Actions tab) from `main`. Do not recreate these as feature branches or merge them into `main`.
