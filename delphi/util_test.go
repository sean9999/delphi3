package delphi

import (
	"io"
	"testing"
)

type deterministicReader byte

func (d deterministicReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = byte(d)
	}
	return len(p), nil
}

// determiRand produces a deterministic randomness generator.
func determiRand(t testing.TB, i byte) io.Reader {
	t.Helper()
	return deterministicReader(i)
}
