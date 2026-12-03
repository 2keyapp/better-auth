import { ScopeAlgebra, ScopeMap } from "./types.mjs";
/**
 * Whether `child` is a DNS-style prefix subset of `parent` for left-hand zone labels.
 * Parent `""` covers all. Child matches parent exactly or ends with `.${parent}`.
 */
export declare function dnsPrefixSubset(child: string, parent: string): boolean;
/**
 * Whether `child` is a path-prefix subset of `parent` for rightward path trees.
 * Parent `""` covers all. Match is segment-bounded (`parent + "/"`), not raw startsWith.
 */
export declare function pathPrefixSubset(child: string, parent: string): boolean;
/**
 * Whether child scope value is ⊆ parent scope value under the given algebra.
 *
 * For `semver`: exact version ⊆ range uses satisfies; range ⊆ range uses range subset.
 */
export declare function scopeValueSubset(child: string | readonly string[], parent: string | readonly string[], algebra: ScopeAlgebra): boolean;
/**
 * Whether two scope values overlap (share any matching resource) under algebra.
 * Used for deny-override detection during assertSubset.
 */
export declare function scopeValuesOverlap(a: string | readonly string[], b: string | readonly string[], algebra: ScopeAlgebra): boolean;
/**
 * Whether child ScopeMap is ⊆ parent ScopeMap.
 */
export declare function scopeMapSubset(child: ScopeMap, parent: ScopeMap, algebraFor: (dimension: string) => ScopeAlgebra | undefined): {
  ok: true;
} | {
  ok: false;
  dimension: string;
  message: string;
};
/**
 * Whether allowScope overlaps denyScope (child allow would authorize something
 * the deny covers). Omitted dimensions on the allow mean ALL → overlap on that dim.
 * A dimension the catalog does not know is assumed to overlap (fail closed).
 */
export declare function scopesOverlapDeny(allowScope: ScopeMap, denyScope: ScopeMap, algebraFor: (dimension: string) => ScopeAlgebra | undefined): boolean;
/**
 * Whether a resource satisfies a grant scope for authorization.
 */
export declare function resourceSatisfiesScope(resource: ScopeMap, grantScope: ScopeMap, algebraFor: (dimension: string) => ScopeAlgebra | undefined): boolean;