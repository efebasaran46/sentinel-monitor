package threatintel

import (
	"hash/fnv"
	"math"
)

type BloomFilter struct {
	bits     []uint64
	bitCount uint64
	k        int
}

func NewBloom(expected int, falsePositiveRate float64) *BloomFilter {
	if expected < 1 {
		expected = 1024
	}
	if falsePositiveRate <= 0 || falsePositiveRate >= 1 {
		falsePositiveRate = 0.01
	}
	m := -float64(expected) * math.Log(falsePositiveRate) / (math.Ln2 * math.Ln2)
	bitCount := uint64(math.Ceil(m))
	if bitCount < 64 {
		bitCount = 64
	}
	k := int(math.Round(float64(bitCount) / float64(expected) * math.Ln2))
	if k < 1 {
		k = 1
	}
	if k > 32 {
		k = 32
	}
	words := (bitCount + 63) / 64
	return &BloomFilter{
		bits:     make([]uint64, words),
		bitCount: words * 64,
		k:        k,
	}
}

func (f *BloomFilter) Add(value string) {
	if f == nil || f.bitCount == 0 {
		return
	}
	h1, h2 := bloomHashes(value)
	for i := 0; i < f.k; i++ {
		index := (h1 + uint64(i)*h2) % f.bitCount
		f.bits[index/64] |= 1 << (index % 64)
	}
}

func (f *BloomFilter) Contains(value string) bool {
	if f == nil || f.bitCount == 0 {
		return false
	}
	h1, h2 := bloomHashes(value)
	for i := 0; i < f.k; i++ {
		index := (h1 + uint64(i)*h2) % f.bitCount
		if f.bits[index/64]&(1<<(index%64)) == 0 {
			return false
		}
	}
	return true
}

func bloomHashes(value string) (uint64, uint64) {
	hasher := fnv.New64a()
	_, _ = hasher.Write([]byte(value))
	base := hasher.Sum64()
	h1 := mix64(base)
	h2 := mix64(base ^ 0x9e3779b97f4a7c15)
	if h2 == 0 {
		h2 = 0x9e3779b97f4a7c15
	}
	return h1, h2
}

func mix64(x uint64) uint64 {
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	return x
}
