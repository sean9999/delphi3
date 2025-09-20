package oracle

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPeer_NickName(t *testing.T) {
	alice := getTestPrincipal(t, "crimson-meadow")
	allie := alice.AsPeer()
	assert.Equal(t, alice.NickName(), allie.NickName())
}

func TestPeer_Save(t *testing.T) {
	allie := getTestPrincipal(t, "crimson-meadow").AsPeer()
	buf := new(bytes.Buffer)
	err := allie.Save(buf)
	assert.NoError(t, err)
	keypairExists := bytes.Contains(buf.Bytes(), []byte("keypair"))
	pubkeyExists := bytes.Contains(buf.Bytes(), []byte("pubkey"))
	assert.False(t, keypairExists)
	assert.True(t, pubkeyExists)
}
