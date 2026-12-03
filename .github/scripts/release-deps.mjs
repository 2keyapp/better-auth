/**
 * Dependency rewriting for git-install release branches.
 *
 * `pnpm pack` turns `workspace:*` into the workspace package's version, e.g.
 * `"@better-auth/core": "1.7.1"`. A consumer then installs that version from
 * npm, which is upstream's build, not this fork's source: it can lack exports
 * the packed dist imports, and it lacks fork-only fixes. So every internal
 * runtime dependency must point at its own release branch, and a release that
 * would pull an internal package from npm is refused.
 *
 * Peer dependencies keep their semver range: the git-installed package carries
 * the same version, so it satisfies them.
 */

const RUNTIME_FIELDS = ["dependencies", "optionalDependencies"];

/** `git+https://github.com/owner/repo.git` → `owner/repo`. */
export function repoSlug(url) {
	const match = /github\.com[/:]([^/]+\/[^/.]+?)(?:\.git)?\/?$/.exec(url ?? "");
	if (!match) {
		throw new Error(`Cannot read a GitHub owner/repo from "${url}"`);
	}
	return match[1];
}

/**
 * @param {Record<string, unknown>} pkgJson packed package.json
 * @param {{ released: Map<string, string>, workspaceNames: Set<string>, slug: string }} ctx
 *   released: package name → its release branch; workspaceNames: every
 *   package in this monorepo; slug: owner/repo for `github:` specs.
 * @returns a copy with internal runtime dependencies on release branches.
 */
export function rewriteInternalDeps(
	pkgJson,
	{ released, workspaceNames, slug },
) {
	const out = { ...pkgJson };
	const unpublished = [];
	for (const field of RUNTIME_FIELDS) {
		const deps = pkgJson[field];
		if (!deps) continue;
		out[field] = Object.fromEntries(
			Object.entries(deps).map(([name, spec]) => {
				const branch = released.get(name);
				if (branch) return [name, `github:${slug}#${branch}`];
				if (workspaceNames.has(name)) unpublished.push(`${name}@${spec}`);
				return [name, spec];
			}),
		);
	}
	if (unpublished.length > 0) {
		throw new Error(
			`${pkgJson.name} depends on ${unpublished.join(", ")} from this workspace, ` +
				"but no release branch publishes it, so consumers would get npm's " +
				"build instead of this source. Add it to .github/release-branch.config.json.",
		);
	}
	return out;
}
