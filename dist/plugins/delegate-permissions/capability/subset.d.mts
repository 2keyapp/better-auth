import { CapabilitySet, Catalog, SubsetResult } from "./types.mjs";
/**
 * Assert every child capability is ⊆ some delegable parent capability.
 * Parent denies are mandatory: child allows must not overlap them.
 */
export declare function assertSubset(child: CapabilitySet, parent: CapabilitySet, catalog: Catalog): SubsetResult;