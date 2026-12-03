import { ActionDef, CapabilitySet, ProfileDef, ScopeDimensionDef } from "../capability/types.mjs";
export type CatalogSeed = {
  readonly serviceId: string;
  readonly actions: readonly ActionDef[];
  readonly scopeDimensions: readonly ScopeDimensionDef[];
  readonly profiles: readonly ProfileDef[];
};
export type { ActionDef, ProfileDef, ScopeDimensionDef };