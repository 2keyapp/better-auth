/**
 * @see https://github.com/2keyapp/better-auth
 */
import { getTestInstance } from "better-auth/test";
import { describe, expect, it } from "vitest";
import { flutter } from "../src";

describe("flutter server plugin", () => {
	it("registers the flutter plugin id", async () => {
		const { auth } = await getTestInstance({
			plugins: [flutter()],
			trustedOrigins: ["myapp://"],
		});
		const ctx = await auth.$context;
		expect(ctx.options.plugins?.some((p) => p.id === "flutter")).toBe(true);
	});

	it("overrides origin from flutter-origin when Origin is missing", async () => {
		const { auth } = await getTestInstance({
			emailAndPassword: { enabled: true },
			plugins: [flutter()],
			trustedOrigins: ["myapp://"],
		});

		const res = await auth.handler(
			new Request("http://localhost:3000/api/auth/ok", {
				method: "GET",
				headers: {
					"flutter-origin": "myapp://",
				},
			}),
		);
		expect(res.status).toBe(200);
	});

	it("does not override an existing Origin header", async () => {
		const { auth } = await getTestInstance({
			emailAndPassword: { enabled: true },
			plugins: [flutter({ disableOriginOverride: false })],
			trustedOrigins: ["https://example.com", "myapp://"],
		});

		const res = await auth.handler(
			new Request("http://localhost:3000/api/auth/ok", {
				method: "GET",
				headers: {
					origin: "https://example.com",
					"flutter-origin": "myapp://",
				},
			}),
		);
		expect(res.status).toBe(200);
	});

	it("rejects same-origin authorizationURL on the proxy endpoint", async () => {
		const { auth } = await getTestInstance({
			plugins: [flutter()],
			trustedOrigins: ["myapp://"],
		});
		const ctx = await auth.$context;
		const base = ctx.baseURL;
		const res = await auth.handler(
			new Request(
				`${base}/flutter-authorization-proxy?authorizationURL=${encodeURIComponent(`${base}/sign-in`)}`,
				{ method: "GET" },
			),
		);
		expect(res.status).toBe(400);
	});

	it("rejects non-https authorizationURL on the proxy endpoint", async () => {
		const { auth } = await getTestInstance({
			plugins: [flutter()],
			trustedOrigins: ["myapp://"],
		});
		const ctx = await auth.$context;
		const res = await auth.handler(
			new Request(
				`${ctx.baseURL}/flutter-authorization-proxy?authorizationURL=${encodeURIComponent("http://evil.example/oauth")}`,
				{ method: "GET" },
			),
		);
		expect(res.status).toBe(400);
	});

	it("rejects authorizationURL containing a fragment", async () => {
		const { auth } = await getTestInstance({
			plugins: [flutter()],
			trustedOrigins: ["myapp://"],
		});
		const ctx = await auth.$context;
		const res = await auth.handler(
			new Request(
				`${ctx.baseURL}/flutter-authorization-proxy?authorizationURL=${encodeURIComponent("https://accounts.google.com/o/oauth2?x=1#frag")}`,
				{ method: "GET" },
			),
		);
		expect(res.status).toBe(400);
	});

	describe("native social sign-in (GET /native/sign-in/social)", () => {
		const setup = () =>
			getTestInstance({
				plugins: [flutter()],
				socialProviders: {
					google: { clientId: "test-client", clientSecret: "test-secret" },
				},
				trustedOrigins: ["myapp://", "http://localhost:*"],
			});
		const signIn = async (query: string) => {
			const { auth } = await setup();
			const ctx = await auth.$context;
			return auth.handler(
				new Request(`${ctx.baseURL}/native/sign-in/social?${query}`, {
					method: "GET",
				}),
			);
		};

		it("redirects to the provider and sets the state cookie in the browser", async () => {
			const res = await signIn(
				`provider=google&callbackURL=${encodeURIComponent("http://localhost:5555/callback?ba_nonce=n1")}`,
			);
			expect(res.status).toBe(302);
			const location = new URL(res.headers.get("location")!);
			expect(location.origin).toBe("https://accounts.google.com");
			expect(location.searchParams.get("state")).toBeTruthy();
			expect(res.headers.get("set-cookie") ?? "").toContain("state");
		});

		it("rejects an untrusted callbackURL", async () => {
			const res = await signIn(
				`provider=google&callbackURL=${encodeURIComponent("https://evil.example/cb")}`,
			);
			expect(res.status).toBe(403);
		});

		it("rejects an untrusted errorCallbackURL", async () => {
			const res = await signIn(
				`provider=google&callbackURL=${encodeURIComponent("http://localhost:5555/callback")}&errorCallbackURL=${encodeURIComponent("https://evil.example/err")}`,
			);
			expect(res.status).toBe(403);
		});

		it("sends an unknown provider back to the app callback with an error", async () => {
			const res = await signIn(
				`provider=nope&callbackURL=${encodeURIComponent("http://localhost:5555/callback?ba_nonce=n1")}`,
			);
			expect(res.status).toBe(302);
			const location = new URL(res.headers.get("location")!);
			expect(location.origin).toBe("http://localhost:5555");
			expect(location.searchParams.get("ba_nonce")).toBe("n1");
			expect(location.searchParams.get("error")).toBeTruthy();
		});
	});

	describe("authorization proxy targets", () => {
		const proxy = async (target: string, authorizationHosts?: string[]) => {
			const { auth } = await getTestInstance({
				plugins: [flutter({ authorizationHosts })],
				socialProviders: {
					google: { clientId: "test-client", clientSecret: "test-secret" },
				},
				trustedOrigins: ["myapp://"],
			});
			const ctx = await auth.$context;
			return auth.handler(
				new Request(
					`${ctx.baseURL}/flutter-authorization-proxy?authorizationURL=${encodeURIComponent(target)}`,
					{ method: "GET" },
				),
			);
		};

		it("redirects to a configured provider", async () => {
			const res = await proxy(
				"https://accounts.google.com/o/oauth2/v2/auth?state=s1",
			);
			expect(res.status).toBe(302);
		});

		it("refuses any other https site (no open redirect)", async () => {
			const res = await proxy("https://evil.example/login?state=s1");
			expect(res.status).toBe(400);
		});

		it("does not sign a state this server did not issue", async () => {
			const res = await proxy(
				"https://accounts.google.com/o/oauth2/v2/auth?state=forged",
			);
			expect(res.status).toBe(302);
			expect(res.headers.get("set-cookie") ?? "").not.toContain("state=");
		});

		it("signs a state this server issued", async () => {
			const { auth } = await getTestInstance({
				plugins: [flutter()],
				socialProviders: {
					google: { clientId: "test-client", clientSecret: "test-secret" },
				},
				trustedOrigins: ["myapp://"],
			});
			const ctx = await auth.$context;
			const { url } = await auth.api.signInSocial({
				body: { provider: "google", callbackURL: "myapp://done" },
			});
			const state = new URL(url!).searchParams.get("state");
			const res = await auth.handler(
				new Request(
					`${ctx.baseURL}/flutter-authorization-proxy?authorizationURL=${encodeURIComponent(url!)}`,
					{ method: "GET" },
				),
			);
			expect(res.status).toBe(302);
			expect(state).toBeTruthy();
			expect(res.headers.get("set-cookie") ?? "").toContain("state=");
		});

		it("allows extra hosts from authorizationHosts", async () => {
			const res = await proxy("https://sso.example.com/authorize?state=s1", [
				"sso.example.com",
			]);
			expect(res.status).toBe(302);
		});
	});
});
