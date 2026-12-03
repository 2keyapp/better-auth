export type PlatformCertCosign = {
  readonly kid: string;
  readonly signedAt: string;
  readonly signature: string;
};
/**
 * Platform co-sign over an X.509 PEM (DER committed as base64).
 * Used for Entity CA roots and machine leaf certificates.
 */
export declare function attachPlatformCertCosign(certPem: string, platformPrivateJwk: Record<string, unknown>, platformKid: string): Promise<PlatformCertCosign>;
export declare function verifyPlatformCertCosign(certPem: string, cosign: PlatformCertCosign, platformPublicJwk: Record<string, unknown>): Promise<boolean>;