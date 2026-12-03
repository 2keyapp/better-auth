import { getAuthStateVerificationIdentifier, HIDE_METADATA } from "better-auth";
import {
	APIError,
	createAuthEndpoint,
	isAPIError,
	signInSocial,
} from "better-auth/api";
import { parseSetCookieHeader, toCookieOptions } from "better-auth/cookies";
import * as z from "zod";

/**
 * Browser entry point for native social sign-in:
 * `GET /native/sign-in/social?provider=google&callbackURL=…`.
 *
 * The native app opens this URL in the system browser. The server builds the
 * provider authorization URL itself, sets the OAuth state cookie in the
 * browser, and redirects to the provider. The URL the user sees carries only a
 * provider id and the app's callback, never a full provider login URL (which
 * browsers' phishing detection flags), and it cannot redirect anywhere else.
 */
export const nativeSignInSocial = createAuthEndpoint(
	"/native/sign-in/social",
	{
		method: "GET",
		query: z.object({
			provider: z.string().min(1),
			callbackURL: z.string().min(1),
			errorCallbackURL: z.string().optional(),
			newUserCallbackURL: z.string().optional(),
			loginHint: z.string().optional(),
			/** Comma-separated extra scopes. */
			scopes: z.string().optional(),
			requestSignUp: z.enum(["true", "false"]).optional(),
		}),
		metadata: HIDE_METADATA,
	},
	async (ctx) => {
		const q = ctx.query;
		// GET requests skip Better Auth's origin-check middleware, so every
		// redirect target is checked against trustedOrigins here.
		for (const [label, url] of [
			["callbackURL", q.callbackURL],
			["errorCallbackURL", q.errorCallbackURL],
			["newUserCallbackURL", q.newUserCallbackURL],
		] as const) {
			if (
				url &&
				!ctx.context.isTrustedOrigin(url, { allowRelativePaths: true })
			) {
				throw new APIError("FORBIDDEN", { message: `Invalid ${label}` });
			}
		}

		let authorizationURL: string;
		try {
			const result = (await signInSocial()({
				...ctx,
				method: "POST",
				body: {
					provider: q.provider,
					callbackURL: q.callbackURL,
					errorCallbackURL: q.errorCallbackURL,
					newUserCallbackURL: q.newUserCallbackURL,
					loginHint: q.loginHint,
					scopes: q.scopes
						?.split(",")
						.map((s) => s.trim())
						.filter(Boolean),
					requestSignUp: q.requestSignUp === "true" ? true : undefined,
					disableRedirect: true,
				},
				asResponse: false,
				returnHeaders: true,
			} as any)) as unknown as {
				headers: Headers;
				response: { url: string };
			};
			// The state cookie must land in this browser for the OAuth callback.
			for (const cookie of result.headers.getSetCookie()) {
				parseSetCookieHeader(cookie).forEach((attrs, name) => {
					ctx.setCookie(name, attrs.value, toCookieOptions(attrs));
				});
			}
			authorizationURL = result.response.url;
		} catch (e) {
			// Send the failure back to the (already validated) app callback so the
			// app can report it instead of waiting for a browser that never returns.
			const code = isAPIError(e)
				? (e.body?.code ?? e.body?.message ?? "sign_in_failed")
				: "sign_in_failed";
			const target = new URL(
				q.errorCallbackURL ?? q.callbackURL,
				ctx.context.baseURL,
			);
			target.searchParams.set("error", String(code));
			return ctx.redirect(target.toString());
		}
		return ctx.redirect(authorizationURL);
	},
);

/**
 * Origins of the configured social providers' authorization endpoints, plus
 * `extra` (e.g. generic OAuth providers). The proxy below only redirects there.
 */
async function providerAuthorizationOrigins(
	ctx: { context: { socialProviders: unknown[] } },
	extra: string[] | undefined,
): Promise<Set<string>> {
	const origins = new Set<string>();
	for (const host of extra ?? []) {
		origins.add(
			host.includes("://") ? new URL(host).origin : `https://${host}`,
		);
	}
	for (const entry of ctx.context.socialProviders ?? []) {
		try {
			const provider = (
				typeof entry === "function" ? await entry() : entry
			) as {
				createAuthorizationURL?: (
					o: Record<string, unknown>,
				) => Promise<URL> | URL;
			};
			const url = await provider.createAuthorizationURL?.({
				state: "probe",
				codeVerifier: "probe".repeat(10),
				redirectURI: "https://localhost/callback",
			});
			if (url) origins.add(new URL(url.toString()).origin);
		} catch {
			// A provider that cannot build a URL without real input is simply not allowed.
		}
	}
	return origins;
}

export const flutterAuthorizationProxy = (
	options: { authorizationHosts?: string[] | undefined } = {},
) =>
	createAuthEndpoint(
		"/flutter-authorization-proxy",
		{
			method: "GET",
			query: z.object({
				authorizationURL: z.string(),
				oauthState: z.string().optional(),
			}),
			metadata: HIDE_METADATA,
		},
		async (ctx) => {
			const { authorizationURL } = ctx.query;

			// This endpoint sets an OAuth state cookie and redirects, so the target
			// must be an external provider authorization endpoint. Reject malformed
			// or non-https targets and any same-origin Better Auth URL: a same-origin
			// target would allow a state cookie to be planted and a
			// login-CSRF / session-fixation flow through the auth domain.
			//
			// A fragment is never part of a valid OAuth authorization endpoint, and a
			// bare trailing "#" parses to an empty url.hash, so reject on the raw value.
			if (authorizationURL.includes("#")) {
				throw new APIError("BAD_REQUEST", {
					message: "Invalid authorizationURL",
				});
			}
			let url: URL;
			try {
				url = new URL(authorizationURL);
			} catch {
				throw new APIError("BAD_REQUEST", {
					message: "Invalid authorizationURL",
				});
			}
			if (
				url.protocol !== "https:" ||
				url.origin === new URL(ctx.context.baseURL).origin
			) {
				throw new APIError("BAD_REQUEST", {
					message: "Invalid authorizationURL",
				});
			}
			// Only to a configured provider: otherwise this endpoint is an open
			// redirect that can bounce users from the auth domain to any site.
			const allowed = await providerAuthorizationOrigins(
				ctx,
				options.authorizationHosts,
			);
			if (!allowed.has(url.origin)) {
				throw new APIError("BAD_REQUEST", {
					message: "Invalid authorizationURL",
				});
			}

			const { oauthState } = ctx.query;
			if (oauthState) {
				const oauthStateCookie = ctx.context.createAuthCookie("oauth_state", {
					maxAge: 10 * 60, // 10 minutes
				});
				ctx.setCookie(
					oauthStateCookie.name,
					oauthState,
					oauthStateCookie.attributes,
				);
				return ctx.redirect(authorizationURL);
			}

			const state = url.searchParams.get("state");
			if (!state) {
				throw new APIError("BAD_REQUEST", {
					message: "Unexpected error",
				});
			}
			// Only sign a state this server issued and still holds; otherwise the
			// proxy would mint a signed state cookie for an attacker-chosen value
			// (upstream GHSA-4wq4-2ppv-q3hg, fixed in @better-auth/expo 1.7.16).
			const verification =
				await ctx.context.internalAdapter.findVerificationValue(
					getAuthStateVerificationIdentifier(state),
				);
			if (!verification || new Date(verification.expiresAt) < new Date()) {
				return ctx.redirect(authorizationURL);
			}
			const stateCookie = ctx.context.createAuthCookie("state", {
				maxAge: 5 * 60, // 5 minutes
			});
			await ctx.setSignedCookie(
				stateCookie.name,
				state,
				ctx.context.secret,
				stateCookie.attributes,
			);
			return ctx.redirect(ctx.query.authorizationURL);
		},
	);
