---
"@2key/auth-native": minor
---

Add `GET /native/sign-in/social` for native browser sign-in: the server builds the provider authorization URL and sets the OAuth state cookie, so the app's link carries only a provider id and its callback (no provider login URL, which browsers' phishing detection flags). Callback URLs are checked against `trustedOrigins`; failures are sent back to the app callback with `?error=`.

`/flutter-authorization-proxy` now only redirects to the authorization endpoints of configured social providers, plus the new `authorizationHosts` option (for generic OAuth providers). Previously it redirected to any https URL with a `state` parameter (open redirect). Apps using the proxy with a provider that is not a configured social provider must list its host in `authorizationHosts`.

The Dart client opts in with `FlutterClientOptions(nativeSignIn: true)`.
