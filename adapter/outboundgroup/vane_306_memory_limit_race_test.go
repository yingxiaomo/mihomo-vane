//go:build race

package outboundgroup

// vane306RestoreAllocCeiling under the race detector: the race runtime accounts
// roughly 175 bytes per element for its shadow metadata (52 MB measured for
// 300k elements), while the old full-array decode still allocated hundreds of
// MB of structs on top of that. Keep the bound well below that footprint.
const vane306RestoreAllocCeiling = 128 << 20
