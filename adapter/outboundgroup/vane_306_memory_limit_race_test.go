//go:build race

package outboundgroup

// vane306RestoreAllocCeiling under the race detector. Same measurement as the
// non-race file (runtime.GC + TotalAlloc delta), but the race runtime accounts
// shadow metadata per live object; the one-pass stream keeps only one scratch
// struct live, so the delta stays far below the full-array decode (>100 MB).
// Bound kept at 64 MiB to absorb shadow bookkeeping without ever admitting the
// full-array mutation.
const vane306RestoreAllocCeiling = 64 << 20
