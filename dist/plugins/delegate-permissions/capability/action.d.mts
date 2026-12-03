/**
 * Whether a granted action covers a requested action.
 * Supports exact match and a single trailing `.*` wildcard (e.g. `cert.*` → `cert.issue`).
 */
export declare function actionCovers(granted: string, requested: string): boolean;