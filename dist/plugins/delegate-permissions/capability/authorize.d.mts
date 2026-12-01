import { AuthorizeResult, CapabilitySet, Catalog, Resource } from "./types.mjs";

//#region src/plugins/delegate-permissions/capability/authorize.d.ts
/**
 * Authorize `action` on `resource` against a principal CapabilitySet.
 * Same function for client PEP and server PEP — do not fork logic.
 *
 * Precedence: matching explicit deny → EXPLICIT_DENY; else matching allow → ok;
 * else NOT_AUTHORIZED.
 */
declare function authorize(grants: CapabilitySet, action: string, resource: Resource, catalog: Catalog): AuthorizeResult;
//#endregion
export { authorize };