import { GenericEndpointContext } from "@better-auth/core";
export interface OAuthProviderInfo {
  id: string;
  enabled: boolean;
  /** IdP-registered redirect URI for social providers (Better Auth callback). */
  redirectUri?: string;
}
export interface OAuthProvidersResponse {
  issuer: string;
  providers: OAuthProviderInfo[];
}
/** Builds login-method discovery payload from runtime Better Auth configuration. */
export declare function buildOAuthProvidersResponse(ctx: GenericEndpointContext): OAuthProvidersResponse;
/** Public discovery for login UIs — which auth methods are enabled on this server. */
export declare const getOAuthProviders: import("better-call").StrictEndpoint<"/.well-known/oauth-providers", {
  method: "GET";
  metadata: {
    openapi: {
      description: string;
      responses: {
        "200": {
          description: string;
          content: {
            "application/json": {
              schema: {
                type: "object";
                properties: {
                  issuer: {
                    type: string;
                  };
                  providers: {
                    type: string;
                    items: {
                      type: string;
                      properties: {
                        id: {
                          type: string;
                        };
                        enabled: {
                          type: string;
                        };
                        redirectUri: {
                          type: string;
                        };
                      };
                      required: string[];
                    };
                  };
                };
                required: string[];
              };
            };
          };
        };
      };
    };
    scope: "server";
  };
}, OAuthProvidersResponse>;