import { CapabilitySet, Catalog, ProfileDef } from "./types.mjs";
/**
 * Expand a named profile into a CapabilitySet using catalog profile defs.
 */
export declare function expandProfile(profile: string, profiles: readonly ProfileDef[], catalog: Catalog): CapabilitySet;