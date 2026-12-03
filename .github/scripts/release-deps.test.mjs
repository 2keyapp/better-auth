// node --test .github/scripts/release-deps.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { repoSlug, rewriteInternalDeps } from "./release-deps.mjs";

const ctx = {
	released: new Map([
		["@better-auth/core", "release-core"],
		["better-auth", "release"],
	]),
	workspaceNames: new Set([
		"@better-auth/core",
		"better-auth",
		"@better-auth/telemetry",
	]),
	slug: "2keyapp/better-auth",
};

test("points internal runtime dependencies at their release branches", () => {
	const out = rewriteInternalDeps(
		{
			name: "better-auth",
			dependencies: { "@better-auth/core": "1.7.1", zod: "^4.0.0" },
			peerDependencies: { "@better-auth/core": "^1.7.1" },
		},
		ctx,
	);
	assert.equal(
		out.dependencies["@better-auth/core"],
		"github:2keyapp/better-auth#release-core",
	);
	assert.equal(out.dependencies.zod, "^4.0.0");
	// Peers keep their range; the git-installed core satisfies it.
	assert.equal(out.peerDependencies["@better-auth/core"], "^1.7.1");
});

test("refuses an internal dependency no release branch publishes", () => {
	assert.throws(
		() =>
			rewriteInternalDeps(
				{
					name: "better-auth",
					dependencies: { "@better-auth/telemetry": "1.7.1" },
				},
				ctx,
			),
		/@better-auth\/telemetry@1\.7\.1.*Add it to/,
	);
});

test("reads owner/repo from the configured repository URL", () => {
	assert.equal(
		repoSlug("git+https://github.com/2keyapp/better-auth.git"),
		"2keyapp/better-auth",
	);
	assert.equal(
		repoSlug("git@github.com:2keyapp/better-auth.git"),
		"2keyapp/better-auth",
	);
	assert.throws(() => repoSlug("https://example.com/x"));
});
