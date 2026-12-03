import { createAuthMiddleware } from "@better-auth/core/api";
import { HIDE_METADATA, getAuthStateVerificationIdentifier } from "better-auth";
import { APIError, createAuthEndpoint, isAPIError, signInSocial } from "better-auth/api";
import { parseSetCookieHeader, toCookieOptions } from "better-auth/cookies";
import * as z from "zod";
// src/callback-nonce.ts
/** Query param the native client puts on `callbackURL` and requires on the `?cookie=` redirect. */
const CALLBACK_NONCE_PARAM = "ba_nonce";
function nativeRedirectHasCallbackNonce(redirectURL) {
	const nonce = redirectURL.searchParams.get(CALLBACK_NONCE_PARAM)?.trim();
	return Boolean(nonce);
}
/**
* Attach a session Set-Cookie to a native / loopback callback Location.
*
* Returns `undefined` when the Location has no callback nonce — cookie-only
* redirects are login CSRF (a copied URL completes an in-flight waiter).
*/
function attachSessionCookieToCallback(location, setCookie) {
	let redirectURL;
	try {
		redirectURL = new URL(location);
	} catch {
		return;
	}
	if (!nativeRedirectHasCallbackNonce(redirectURL)) return;
	redirectURL.searchParams.set("cookie", setCookie);
	return redirectURL.toString();
}
// src/routes.ts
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
const nativeSignInSocial = createAuthEndpoint("/native/sign-in/social", {
	method: "GET",
	query: z.object({
		provider: z.string().min(1),
		callbackURL: z.string().min(1),
		errorCallbackURL: z.string().optional(),
		newUserCallbackURL: z.string().optional(),
		loginHint: z.string().optional(),
		/** Comma-separated extra scopes. */
		scopes: z.string().optional(),
		requestSignUp: z.enum(["true", "false"]).optional()
	}),
	metadata: HIDE_METADATA
}, async (ctx) => {
	const q = ctx.query;
	for (const [label, url] of [
		["callbackURL", q.callbackURL],
		["errorCallbackURL", q.errorCallbackURL],
		["newUserCallbackURL", q.newUserCallbackURL]
	]) if (url && !ctx.context.isTrustedOrigin(url, { allowRelativePaths: true })) throw new APIError("FORBIDDEN", { message: `Invalid ${label}` });
	let authorizationURL;
	try {
		const result = await signInSocial()({
			...ctx,
			method: "POST",
			body: {
				provider: q.provider,
				callbackURL: q.callbackURL,
				errorCallbackURL: q.errorCallbackURL,
				newUserCallbackURL: q.newUserCallbackURL,
				loginHint: q.loginHint,
				scopes: q.scopes?.split(",").map((s) => s.trim()).filter(Boolean),
				requestSignUp: q.requestSignUp === "true" ? true : void 0,
				disableRedirect: true
			},
			asResponse: false,
			returnHeaders: true
		});
		for (const cookie of result.headers.getSetCookie()) parseSetCookieHeader(cookie).forEach((attrs, name) => {
			ctx.setCookie(name, attrs.value, toCookieOptions(attrs));
		});
		authorizationURL = result.response.url;
	} catch (e) {
		const code = isAPIError(e) ? e.body?.code ?? e.body?.message ?? "sign_in_failed" : "sign_in_failed";
		const target = new URL(q.errorCallbackURL ?? q.callbackURL, ctx.context.baseURL);
		target.searchParams.set("error", String(code));
		return ctx.redirect(target.toString());
	}
	return ctx.redirect(authorizationURL);
});
/**
* Origins of the configured social providers' authorization endpoints, plus
* `extra` (e.g. generic OAuth providers). The proxy below only redirects there.
*/
async function providerAuthorizationOrigins(ctx, extra) {
	const origins = /* @__PURE__ */ new Set();
	for (const host of extra ?? []) origins.add(host.includes("://") ? new URL(host).origin : `https://${host}`);
	for (const entry of ctx.context.socialProviders ?? []) try {
		const url = await (typeof entry === "function" ? await entry() : entry).createAuthorizationURL?.({
			state: "probe",
			codeVerifier: "probe".repeat(10),
			redirectURI: "https://localhost/callback"
		});
		if (url) origins.add(new URL(url.toString()).origin);
	} catch {}
	return origins;
}
const flutterAuthorizationProxy = (options = {}) => createAuthEndpoint("/flutter-authorization-proxy", {
	method: "GET",
	query: z.object({
		authorizationURL: z.string(),
		oauthState: z.string().optional()
	}),
	metadata: HIDE_METADATA
}, async (ctx) => {
	const { authorizationURL } = ctx.query;
	if (authorizationURL.includes("#")) throw new APIError("BAD_REQUEST", { message: "Invalid authorizationURL" });
	let url;
	try {
		url = new URL(authorizationURL);
	} catch {
		throw new APIError("BAD_REQUEST", { message: "Invalid authorizationURL" });
	}
	if (url.protocol !== "https:" || url.origin === new URL(ctx.context.baseURL).origin) throw new APIError("BAD_REQUEST", { message: "Invalid authorizationURL" });
	if (!(await providerAuthorizationOrigins(ctx, options.authorizationHosts)).has(url.origin)) throw new APIError("BAD_REQUEST", { message: "Invalid authorizationURL" });
	const { oauthState } = ctx.query;
	if (oauthState) {
		const oauthStateCookie = ctx.context.createAuthCookie("oauth_state", { maxAge: 600 });
		ctx.setCookie(oauthStateCookie.name, oauthState, oauthStateCookie.attributes);
		return ctx.redirect(authorizationURL);
	}
	const state = url.searchParams.get("state");
	if (!state) throw new APIError("BAD_REQUEST", { message: "Unexpected error" });
	const verification = await ctx.context.internalAdapter.findVerificationValue(getAuthStateVerificationIdentifier(state));
	if (!verification || new Date(verification.expiresAt) < /* @__PURE__ */ new Date()) return ctx.redirect(authorizationURL);
	const stateCookie = ctx.context.createAuthCookie("state", { maxAge: 300 });
	await ctx.setSignedCookie(stateCookie.name, state, ctx.context.secret, stateCookie.attributes);
	return ctx.redirect(ctx.query.authorizationURL);
});
// src/version.ts
const PACKAGE_VERSION = "1.6.23";
// src/index.ts
/**
* Better Auth server plugin for native (Flutter / Dart) clients.
*
* Adds trusted-origin helpers for custom URL schemes, copies
* `flutter-origin` into the request origin header (so CSRF/origin
* checks work without a browser Origin), and attaches session cookies
* to deep-link redirects after OAuth / magic-link / email verification
* only when the registered `callbackURL` echoes a `ba_nonce`.
*
* Wire plugin id remains `"flutter"` for backward compatibility with
* existing clients and `flutter-origin` headers.
*/
const authNative = (options) => {
	return {
		id: "flutter",
		version: PACKAGE_VERSION,
		init: () => {
			return { options: { trustedOrigins: [] } };
		},
		async onRequest(request) {
			if (options?.disableOriginOverride || request.headers.get("origin")) return;
			/**
			* To bypass origin check from Flutter clients, set the origin
			* header from the flutter-origin header.
			*/
			const flutterOrigin = request.headers.get("flutter-origin");
			if (!flutterOrigin) return;
			try {
				request.headers.set("origin", flutterOrigin);
				return { request };
			} catch {
				const newHeaders = new Headers(request.headers);
				newHeaders.set("origin", flutterOrigin);
				return { request: new Request(request, { headers: newHeaders }) };
			}
		},
		hooks: { after: [{
			matcher(context) {
				return !!(context.path?.startsWith("/callback") || context.path?.startsWith("/oauth2/callback") || context.path?.startsWith("/magic-link/verify") || context.path?.startsWith("/verify-email"));
			},
			handler: createAuthMiddleware(async (ctx) => {
				const headers = ctx.context.responseHeaders;
				const location = headers?.get("location");
				if (!location) return;
				if (location.includes("/oauth-proxy-callback")) return;
				let redirectURL;
				try {
					redirectURL = new URL(location);
				} catch {
					return;
				}
				const isHttpRedirect = redirectURL.protocol === "http:" || redirectURL.protocol === "https:";
				const isLoopbackHttpRedirect = isHttpRedirect && (redirectURL.hostname === "localhost" || redirectURL.hostname === "127.0.0.1");
				if (isHttpRedirect && !isLoopbackHttpRedirect) return;
				if (!ctx.context.isTrustedOrigin(location)) return;
				const cookie = headers?.get("set-cookie");
				if (!cookie) return;
				const next = attachSessionCookieToCallback(location, cookie);
				if (!next) return;
				ctx.setHeader("location", next);
			})
		}] },
		endpoints: {
			flutterAuthorizationProxy: flutterAuthorizationProxy({ authorizationHosts: options?.authorizationHosts }),
			nativeSignInSocial
		},
		options
	};
};
/** @deprecated Prefer {@link authNative}. Same implementation. */
const flutter = authNative;
export { CALLBACK_NONCE_PARAM, attachSessionCookieToCallback, authNative, flutter, nativeRedirectHasCallbackNonce };
