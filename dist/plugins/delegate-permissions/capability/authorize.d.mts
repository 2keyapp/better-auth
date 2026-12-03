import { AuthorizeResult, CapabilitySet, Catalog, Resource } from "./types.mjs";
/**
 * Authorize `action` on `resource` against a principal CapabilitySet.
 * Same function for client PEP and server PEP — do not fork logic.
 *
 * Precedence: matching explicit deny → EXPLICIT_DENY; else matching allow → ok;
 * else NOT_AUTHORIZED.
 */
export declare function authorize(grants: CapabilitySet, action: string, resource: Resource, catalog: Catalog): AuthorizeResult;