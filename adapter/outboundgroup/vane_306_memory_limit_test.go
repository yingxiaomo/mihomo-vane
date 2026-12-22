//go:build !race

package outboundgroup

// vane306RestoreAllocCeiling bounds the bytes the streaming restore may
// allocate for the 300k-element payload. The streaming path allocates only the
// decoder buffer (~40 KB measured); the old full-array decode allocated a slice
// holding every struct (hundreds of MB).
const vane306RestoreAllocCeiling = 32 << 20
