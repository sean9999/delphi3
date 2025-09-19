package delphi

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func determinisitcKeyPair(t testing.TB, seed byte) KeyPair {
	t.Helper()
	randy := determiRand(t, seed)
	kp := NewKeyPair(randy)
	return kp
}

func TestNewKeyPair(t *testing.T) {

	kp := determinisitcKeyPair(t, 1)

	t.Run("not zero", func(t *testing.T) {
		for _, k := range kp {
			assert.NotEqual(t, ZeroKey, k)
		}
	})

	t.Run("is zero", func(t *testing.T) {
		kp := KeyPair{}
		for _, k := range kp {
			assert.Equal(t, ZeroKey, k)
		}
	})

}

func TestKeyPair_Bytes(t *testing.T) {
	kp := determinisitcKeyPair(t, 1)
	data := kp.Bytes()
	assert.Equal(t, data[:64], Key(kp.PublicKey()).Bytes())
	assert.Equal(t, data[64:], Key(kp.PrivateKey()).Bytes())
}

func TestKeyPair_String(t *testing.T) {
	kp := determinisitcKeyPair(t, 1)
	assert.Equal(t, "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a2098a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101", kp.String())
}
