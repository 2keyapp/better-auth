import { CapabilitySet, Catalog, SubsetResult } from "./types.mjs";

//#region src/plugins/delegate-permissions/capability/subset.d.ts
/**
 * Assert every child capability is ⊆ some delegable parent capability.
 * Parent denies are mandatory: child allows must not overlap them.
 */
declare function assertSubset(child: CapabilitySet, parent: CapabilitySet, catalog: Catalog): SubsetResult;
//#endregion
export { assertSubset };