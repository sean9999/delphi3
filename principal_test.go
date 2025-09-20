package oracle

import (
	"bytes"
	"oracle2/delphi"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewPrincipal(t *testing.T) {

	t.Run("happy path", func(t *testing.T) {
		alice := NewPrincipal(fakeRand(11))
		nick := alice.NickName()
		assert.Equal(t, "restless-mountain", nick)
		assert.Panics(t, func() {
			eve := new(Principal)
			_ = eve.NickName()
		})
	})

	t.Run("zero key should panic", func(t *testing.T) {
		assert.Panics(t, func() {
			eve := NewPrincipal(fakeRand(0))
			_ = eve.NickName()
		})
	})
}

func TestLoadPrincipal(t *testing.T) {
	alice := getTestPrincipal(t, "alice")
	alice.Props["favourite colour"] = "blue"
	nick := alice.NickName()
	assert.Equal(t, "falling-dawn", nick)
	assert.Equal(t, "blue", alice.Props["favourite colour"])
}

func TestPrincipal_AsPeer(t *testing.T) {
	alice := getTestPrincipal(t, "falling-dawn")
	peer := alice.AsPeer()
	buf := new(bytes.Buffer)
	err := peer.Save(buf)
	assert.NoError(t, err)
}

func TestPrincipal_MustBeValid(t *testing.T) {
	assert.Panics(t, func() {
		malory := NewPrincipal(fakeRand(1))
		malory.Props = nil
		malory.MustBeValid()
	})
	assert.Panics(t, func() {
		malory := NewPrincipal(fakeRand(1))
		malory.KeyPair[0] = delphi.Key{} // the existence of a zero-key should cause panic
		malory.MustBeValid()
	})
	assert.Panics(t, func() {
		malory := NewPrincipal(fakeRand(1))
		malory.KeyPair[1] = delphi.Key{} // the existence of a zero-key should cause panic
		malory.MustBeValid()
	})
}

func TestPrincipal_Save(t *testing.T) {
	alice := getTestPrincipal(t, "alice")
	alice.Props["favourite band"] = "Nirvana"
	buf := new(bytes.Buffer)
	err := alice.SaveJSON(buf)
	assert.NoError(t, err)
	keyExists := bytes.Contains(buf.Bytes(), []byte("favourite band"))
	valExists := bytes.Contains(buf.Bytes(), []byte("Nirvana"))
	assert.True(t, keyExists)
	assert.True(t, valExists)
}

func TestPrincipal_SavePeers(t *testing.T) {
	alice := NewPrincipal(fakeRand(1))
	bob := NewPrincipal(fakeRand(3)).AsPeer()
	carl := NewPrincipal(fakeRand(4)).AsPeer()
	dan := NewPrincipal(fakeRand(5)).AsPeer()
	alice.AddPeer(bob)
	alice.AddPeer(carl)
	alice.AddPeer(dan)
	assert.True(t, alice.HasPeer(bob.PublicKey))
	someKey := delphi.NewKey(fakeRand(7))
	assert.False(t, alice.HasPeer(delphi.PublicKey(someKey)))
	assert.Len(t, alice.Peers, 3)
}
