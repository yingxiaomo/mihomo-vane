//go:build !race

package outboundgroup

// vane306RestoreAllocCeiling bounds the bytes the streaming restore may
// allocate for the 300k-element `{}` payload.
//
// Measurement: runtime.GC() then runtime.ReadMemStats TotalAlloc delta across
// state.restore(payload). The one-pass stream reuses one scratch struct, so the
// measured delta is ~40 KB (40,024 bytes on the audit host); the old full-array
// decode materialised 300k vanePersistedNode values (>100 MB). 4 MiB leaves two
// orders of magnitude of headroom for decoder growth while still failing the
// full-array mutation decisively.
const vane306RestoreAllocCeiling = 4 << 20
