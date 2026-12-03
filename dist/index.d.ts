/** Query param the native client puts on `callbackURL` and requires on the `?cookie=` redirect. */
export declare const CALLBACK_NONCE_PARAM = "ba_nonce";
export declare function nativeRedirectHasCallbackNonce(redirectURL: URL): boolean;
/**
 * Attach a session Set-Cookie to a native / loopback callback Location.
 *
 * Returns `undefined` when the Location has no callback nonce — cookie-only
 * redirects are login CSRF (a copied URL completes an in-flight waiter).
 */
export declare function attachSessionCookieToCallback(location: string, setCookie: string): string | undefined;
export interface AuthNativeOptions {
  /**
   * Disable origin override for native API routes.
   * When set to true, the origin header will not be overridden from
   * the `flutter-origin` request header (legacy header name kept for clients).
   */
  disableOriginOverride?: boolean | undefined;
  /**
   * Extra authorization hosts `/flutter-authorization-proxy` may redirect to
   * (e.g. generic OAuth providers). Configured social providers are always
   * allowed; any other target is rejected so the proxy is not an open redirect.
   */
  authorizationHosts?: string[] | undefined;
}
/** @deprecated Use {@link AuthNativeOptions}. */
export type FlutterOptions = AuthNativeOptions;
declare module "@better-auth/core" {
  interface BetterAuthPluginRegistry<AuthOptions, Options> {
    flutter: {
      creator: typeof authNative;
    };
  }
}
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
export declare const authNative: (options?: AuthNativeOptions | undefined) => {
  id: "flutter";
  version: string;
  init: () => {
    options: {
      trustedOrigins: never[];
    };
  };
  onRequest(request: Request): Promise<{
    request: Request;
  } | undefined>;
  hooks: {
    after: {
      matcher(context: import("better-auth").HookEndpointContext): boolean;
      handler: import("better-call").Middleware<import("better-call").MiddlewareOptions, (inputContext: import("better-call").MiddlewareInputContext<import("better-call").MiddlewareOptions>) => Promise<void>>;
    }[];
  };
  endpoints: {
    flutterAuthorizationProxy: import("better-call").StrictEndpoint<"/flutter-authorization-proxy", {
      method: "GET";
      query: import("zod").ZodObject<{
        authorizationURL: import("zod").ZodString;
        oauthState: import("zod").ZodOptional<import("zod").ZodString>;
      }, import("zod/v4/core").$strip>;
      metadata: {
        readonly scope: "server";
      };
    }, {
      status: ("OK" | "CREATED" | "ACCEPTED" | "NO_CONTENT" | "MULTIPLE_CHOICES" | "MOVED_PERMANENTLY" | "FOUND" | "SEE_OTHER" | "NOT_MODIFIED" | "TEMPORARY_REDIRECT" | "BAD_REQUEST" | "UNAUTHORIZED" | "PAYMENT_REQUIRED" | "FORBIDDEN" | "NOT_FOUND" | "METHOD_NOT_ALLOWED" | "NOT_ACCEPTABLE" | "PROXY_AUTHENTICATION_REQUIRED" | "REQUEST_TIMEOUT" | "CONFLICT" | "GONE" | "LENGTH_REQUIRED" | "PRECONDITION_FAILED" | "PAYLOAD_TOO_LARGE" | "URI_TOO_LONG" | "UNSUPPORTED_MEDIA_TYPE" | "RANGE_NOT_SATISFIABLE" | "EXPECTATION_FAILED" | "I'M_A_TEAPOT" | "MISDIRECTED_REQUEST" | "UNPROCESSABLE_ENTITY" | "LOCKED" | "FAILED_DEPENDENCY" | "TOO_EARLY" | "UPGRADE_REQUIRED" | "PRECONDITION_REQUIRED" | "TOO_MANY_REQUESTS" | "REQUEST_HEADER_FIELDS_TOO_LARGE" | "UNAVAILABLE_FOR_LEGAL_REASONS" | "INTERNAL_SERVER_ERROR" | "NOT_IMPLEMENTED" | "BAD_GATEWAY" | "SERVICE_UNAVAILABLE" | "GATEWAY_TIMEOUT" | "HTTP_VERSION_NOT_SUPPORTED" | "VARIANT_ALSO_NEGOTIATES" | "INSUFFICIENT_STORAGE" | "LOOP_DETECTED" | "NOT_EXTENDED" | "NETWORK_AUTHENTICATION_REQUIRED") | import("better-call").Status;
      body: ({
        message?: string;
        code?: string;
        cause?: unknown;
      } & Record<string, any>) | undefined;
      headers: HeadersInit;
      statusCode: number;
      name: string;
      message: string;
      stack?: string;
      cause?: unknown;
    }>;
    nativeSignInSocial: import("better-call").StrictEndpoint<"/native/sign-in/social", {
      method: "GET";
      query: import("zod").ZodObject<{
        provider: import("zod").ZodString;
        callbackURL: import("zod").ZodString;
        errorCallbackURL: import("zod").ZodOptional<import("zod").ZodString>;
        newUserCallbackURL: import("zod").ZodOptional<import("zod").ZodString>;
        loginHint: import("zod").ZodOptional<import("zod").ZodString>;
        scopes: import("zod").ZodOptional<import("zod").ZodString>;
        requestSignUp: import("zod").ZodOptional<import("zod").ZodEnum<{
          true: "true";
          false: "false";
        }>>;
      }, import("zod/v4/core").$strip>;
      metadata: {
        readonly scope: "server";
      };
    }, {
      status: ("OK" | "CREATED" | "ACCEPTED" | "NO_CONTENT" | "MULTIPLE_CHOICES" | "MOVED_PERMANENTLY" | "FOUND" | "SEE_OTHER" | "NOT_MODIFIED" | "TEMPORARY_REDIRECT" | "BAD_REQUEST" | "UNAUTHORIZED" | "PAYMENT_REQUIRED" | "FORBIDDEN" | "NOT_FOUND" | "METHOD_NOT_ALLOWED" | "NOT_ACCEPTABLE" | "PROXY_AUTHENTICATION_REQUIRED" | "REQUEST_TIMEOUT" | "CONFLICT" | "GONE" | "LENGTH_REQUIRED" | "PRECONDITION_FAILED" | "PAYLOAD_TOO_LARGE" | "URI_TOO_LONG" | "UNSUPPORTED_MEDIA_TYPE" | "RANGE_NOT_SATISFIABLE" | "EXPECTATION_FAILED" | "I'M_A_TEAPOT" | "MISDIRECTED_REQUEST" | "UNPROCESSABLE_ENTITY" | "LOCKED" | "FAILED_DEPENDENCY" | "TOO_EARLY" | "UPGRADE_REQUIRED" | "PRECONDITION_REQUIRED" | "TOO_MANY_REQUESTS" | "REQUEST_HEADER_FIELDS_TOO_LARGE" | "UNAVAILABLE_FOR_LEGAL_REASONS" | "INTERNAL_SERVER_ERROR" | "NOT_IMPLEMENTED" | "BAD_GATEWAY" | "SERVICE_UNAVAILABLE" | "GATEWAY_TIMEOUT" | "HTTP_VERSION_NOT_SUPPORTED" | "VARIANT_ALSO_NEGOTIATES" | "INSUFFICIENT_STORAGE" | "LOOP_DETECTED" | "NOT_EXTENDED" | "NETWORK_AUTHENTICATION_REQUIRED") | import("better-call").Status;
      body: ({
        message?: string;
        code?: string;
        cause?: unknown;
      } & Record<string, any>) | undefined;
      headers: HeadersInit;
      statusCode: number;
      name: string;
      message: string;
      stack?: string;
      cause?: unknown;
    }>;
  };
  options: AuthNativeOptions | undefined;
};
/** @deprecated Prefer {@link authNative}. Same implementation. */
export declare const flutter: (options?: AuthNativeOptions | undefined) => {
  id: "flutter";
  version: string;
  init: () => {
    options: {
      trustedOrigins: never[];
    };
  };
  onRequest(request: Request): Promise<{
    request: Request;
  } | undefined>;
  hooks: {
    after: {
      matcher(context: import("better-auth").HookEndpointContext): boolean;
      handler: import("better-call").Middleware<import("better-call").MiddlewareOptions, (inputContext: import("better-call").MiddlewareInputContext<import("better-call").MiddlewareOptions>) => Promise<void>>;
    }[];
  };
  endpoints: {
    flutterAuthorizationProxy: import("better-call").StrictEndpoint<"/flutter-authorization-proxy", {
      method: "GET";
      query: import("zod").ZodObject<{
        authorizationURL: import("zod").ZodString;
        oauthState: import("zod").ZodOptional<import("zod").ZodString>;
      }, import("zod/v4/core").$strip>;
      metadata: {
        readonly scope: "server";
      };
    }, {
      status: ("OK" | "CREATED" | "ACCEPTED" | "NO_CONTENT" | "MULTIPLE_CHOICES" | "MOVED_PERMANENTLY" | "FOUND" | "SEE_OTHER" | "NOT_MODIFIED" | "TEMPORARY_REDIRECT" | "BAD_REQUEST" | "UNAUTHORIZED" | "PAYMENT_REQUIRED" | "FORBIDDEN" | "NOT_FOUND" | "METHOD_NOT_ALLOWED" | "NOT_ACCEPTABLE" | "PROXY_AUTHENTICATION_REQUIRED" | "REQUEST_TIMEOUT" | "CONFLICT" | "GONE" | "LENGTH_REQUIRED" | "PRECONDITION_FAILED" | "PAYLOAD_TOO_LARGE" | "URI_TOO_LONG" | "UNSUPPORTED_MEDIA_TYPE" | "RANGE_NOT_SATISFIABLE" | "EXPECTATION_FAILED" | "I'M_A_TEAPOT" | "MISDIRECTED_REQUEST" | "UNPROCESSABLE_ENTITY" | "LOCKED" | "FAILED_DEPENDENCY" | "TOO_EARLY" | "UPGRADE_REQUIRED" | "PRECONDITION_REQUIRED" | "TOO_MANY_REQUESTS" | "REQUEST_HEADER_FIELDS_TOO_LARGE" | "UNAVAILABLE_FOR_LEGAL_REASONS" | "INTERNAL_SERVER_ERROR" | "NOT_IMPLEMENTED" | "BAD_GATEWAY" | "SERVICE_UNAVAILABLE" | "GATEWAY_TIMEOUT" | "HTTP_VERSION_NOT_SUPPORTED" | "VARIANT_ALSO_NEGOTIATES" | "INSUFFICIENT_STORAGE" | "LOOP_DETECTED" | "NOT_EXTENDED" | "NETWORK_AUTHENTICATION_REQUIRED") | import("better-call").Status;
      body: ({
        message?: string;
        code?: string;
        cause?: unknown;
      } & Record<string, any>) | undefined;
      headers: HeadersInit;
      statusCode: number;
      name: string;
      message: string;
      stack?: string;
      cause?: unknown;
    }>;
    nativeSignInSocial: import("better-call").StrictEndpoint<"/native/sign-in/social", {
      method: "GET";
      query: import("zod").ZodObject<{
        provider: import("zod").ZodString;
        callbackURL: import("zod").ZodString;
        errorCallbackURL: import("zod").ZodOptional<import("zod").ZodString>;
        newUserCallbackURL: import("zod").ZodOptional<import("zod").ZodString>;
        loginHint: import("zod").ZodOptional<import("zod").ZodString>;
        scopes: import("zod").ZodOptional<import("zod").ZodString>;
        requestSignUp: import("zod").ZodOptional<import("zod").ZodEnum<{
          true: "true";
          false: "false";
        }>>;
      }, import("zod/v4/core").$strip>;
      metadata: {
        readonly scope: "server";
      };
    }, {
      status: ("OK" | "CREATED" | "ACCEPTED" | "NO_CONTENT" | "MULTIPLE_CHOICES" | "MOVED_PERMANENTLY" | "FOUND" | "SEE_OTHER" | "NOT_MODIFIED" | "TEMPORARY_REDIRECT" | "BAD_REQUEST" | "UNAUTHORIZED" | "PAYMENT_REQUIRED" | "FORBIDDEN" | "NOT_FOUND" | "METHOD_NOT_ALLOWED" | "NOT_ACCEPTABLE" | "PROXY_AUTHENTICATION_REQUIRED" | "REQUEST_TIMEOUT" | "CONFLICT" | "GONE" | "LENGTH_REQUIRED" | "PRECONDITION_FAILED" | "PAYLOAD_TOO_LARGE" | "URI_TOO_LONG" | "UNSUPPORTED_MEDIA_TYPE" | "RANGE_NOT_SATISFIABLE" | "EXPECTATION_FAILED" | "I'M_A_TEAPOT" | "MISDIRECTED_REQUEST" | "UNPROCESSABLE_ENTITY" | "LOCKED" | "FAILED_DEPENDENCY" | "TOO_EARLY" | "UPGRADE_REQUIRED" | "PRECONDITION_REQUIRED" | "TOO_MANY_REQUESTS" | "REQUEST_HEADER_FIELDS_TOO_LARGE" | "UNAVAILABLE_FOR_LEGAL_REASONS" | "INTERNAL_SERVER_ERROR" | "NOT_IMPLEMENTED" | "BAD_GATEWAY" | "SERVICE_UNAVAILABLE" | "GATEWAY_TIMEOUT" | "HTTP_VERSION_NOT_SUPPORTED" | "VARIANT_ALSO_NEGOTIATES" | "INSUFFICIENT_STORAGE" | "LOOP_DETECTED" | "NOT_EXTENDED" | "NETWORK_AUTHENTICATION_REQUIRED") | import("better-call").Status;
      body: ({
        message?: string;
        code?: string;
        cause?: unknown;
      } & Record<string, any>) | undefined;
      headers: HeadersInit;
      statusCode: number;
      name: string;
      message: string;
      stack?: string;
      cause?: unknown;
    }>;
  };
  options: AuthNativeOptions | undefined;
};