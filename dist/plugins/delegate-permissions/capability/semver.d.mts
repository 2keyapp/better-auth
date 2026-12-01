//#region src/plugins/delegate-permissions/capability/semver.d.ts
/**
 * Closed v1 semver algebra for DP scope matching / attenuation.
 *
 * Supported range forms:
 * - exact: `1.2.3`
 * - wildcard: `1.2.x`, `1.2.*`, `1.x`, `1.*`
 * - caret: `^1.2.3`
 * - tilde: `~1.2.3`
 * - comparator pair: `>=1.2.3 <2.0.0`
 *
 * Prerelease versions fail closed unless the range is an exact match to that
 * prerelease string.
 */
type SemVer = {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: string | null;
};
/** Interval over release versions. Exact points use lo===hi with both inclusive. */
type SemVerInterval = {
  readonly lo: SemVer;
  readonly hi: SemVer | null;
  readonly loInclusive: boolean;
  readonly hiInclusive: boolean;
};
declare function parseExactVersion(input: string): SemVer | null;
declare function isExactVersion(input: string): boolean;
/**
 * Parse a v1 range into a single interval. Returns null if unsupported.
 */
declare function parseRangeToInterval(range: string): SemVerInterval | null;
/** True if exact `version` satisfies `range`. */
declare function semverSatisfies(version: string, range: string): boolean;
/**
 * True if every version matched by `childRange` is also matched by `parentRange`.
 */
declare function semverRangeSubset(childRange: string, parentRange: string): boolean;
/** True if two ranges / versions have overlapping version sets. */
declare function semverRangesOverlap(a: string, b: string): boolean;
//#endregion
export { isExactVersion, parseExactVersion, parseRangeToInterval, semverRangeSubset, semverRangesOverlap, semverSatisfies };