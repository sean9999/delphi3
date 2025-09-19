package message

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewMessage(t *testing.T) {
	t.Run("nil nonce", func(t *testing.T) {
		msg := NewMessage(nil)
		assert.NotNil(t, msg)
		assert.Nil(t, msg.Nonce)
	})
	t.Run("non nil nonce", func(t *testing.T) {
		randy := determiRand(t, 3)
		msg := NewMessage(randy)
		assert.NotNil(t, msg)
		assert.NotNil(t, msg.Nonce)
	})
}

func TestMessage_Encrypt(t *testing.T) {
	randy := determiRand(t, 7)
	//alice := alice(t)
	bob := bob(t)
	msg := NewMessage(randy)
	msg.PlainText = []byte("hello world")
	err := msg.Encrypt(randy, bob.PublicKey())
	assert.NoError(t, err)
	assert.Nil(t, msg.PlainText)
	assert.NotNil(t, msg.CipherText)
	err = msg.Decrypt(bob)
	assert.NoError(t, err)
	assert.NotNil(t, msg.PlainText)
	assert.Equal(t, []byte("hello world"), msg.PlainText)
}

func alice(t *testing.T) KeyPair {
	t.Helper()
	randy := determiRand(t, 3)
	return NewKeyPair(randy)
}

func bob(t *testing.T) KeyPair {
	t.Helper()
	randy := determiRand(t, 4)
	return NewKeyPair(randy)
}

func TestMessage_Sign(t *testing.T) {
	alice := alice(t)
	randy := determiRand(t, 7)
	msg := NewMessage(randy)
	err := msg.Sign(alice)
	assert.NoError(t, err)
	ok := msg.Verify(alice.PublicKey())
	assert.True(t, ok)
}
