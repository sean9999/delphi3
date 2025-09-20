package oracle

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

type fakeRand byte

func (f fakeRand) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = byte(f)
	}
	return len(p), nil
}

func generateAlice(t testing.TB) {
	t.Helper()
	alice := NewPrincipal(fakeRand(1))

	buf := new(bytes.Buffer)
	err := alice.Save(buf)
	assert.NoError(t, err)
	err = os.WriteFile("testdata/alice.priv.json", buf.Bytes(), 0666)
	assert.NoError(t, err)
}

func getAlice(t testing.TB) *Principal {
	t.Helper()
	f, err := os.Open("testdata/alice.priv.json")
	assert.NoError(t, err)
	alice, err := LoadPrincipal(f)
	assert.NoError(t, err)
	return alice
}

func saveAlice(t testing.TB, alice *Principal) {
	t.Helper()
	//f, err := os.Open("testdata/alice.priv.json")
	//assert.NoError(t, err)
	buf := new(bytes.Buffer)
	err := alice.Save(buf)
	assert.NoError(t, err)
	err = os.WriteFile("testdata/alice.priv.json", buf.Bytes(), 0666)
	assert.NoError(t, err)
}
