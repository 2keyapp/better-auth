//#region src/plugins/delegate-permissions/capability/types.ts
/** Resolve capability effect with v1 default. */
function effectOf(capability) {
	return capability.effect ?? "allow";
}
//#endregion
export { effectOf };
