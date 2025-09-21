package message

import (
	"encoding/hex"
	"io"
	"oracle2/delphi"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type deterministicReader byte

func (d deterministicReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = byte(d)
	}
	return len(p), nil
}

// dRand produces a deterministic randomness generator.
func dRand(t testing.TB, i byte) io.Reader {
	t.Helper()
	return deterministicReader(i)
}

func TestNewMessage(t *testing.T) {
	t.Run("nil nonce", func(t *testing.T) {
		msg := NewMessage(nil)
		assert.NotNil(t, msg)
		assert.Nil(t, msg.Nonce)
	})
	t.Run("non nil nonce", func(t *testing.T) {
		randy := dRand(t, 3)
		msg := NewMessage(randy)
		assert.NotNil(t, msg)
		assert.NotNil(t, msg.Nonce)
	})
}

func TestMessage_Encrypt(t *testing.T) {
	randy := dRand(t, 7)
	alice := alice(t)
	bob := bob(t)
	msg := NewMessage(randy)
	msg.PlainText = []byte("hello world")
	err := msg.Encrypt(randy, bob.PublicKey(), alice)
	assert.NoError(t, err)
	assert.Nil(t, msg.PlainText)
	assert.NotNil(t, msg.CipherText)
	err = msg.Decrypt(bob)
	assert.NoError(t, err)
	assert.NotNil(t, msg.PlainText)
	assert.Equal(t, []byte("hello world"), msg.PlainText)
}

func alice(t *testing.T) delphi.KeyPair {
	t.Helper()
	randy := dRand(t, 3)
	return delphi.NewKeyPair(randy)
}

func bob(t *testing.T) delphi.KeyPair {
	t.Helper()
	randy := dRand(t, 4)
	return delphi.NewKeyPair(randy)
}

func TestMessage_Sign(t *testing.T) {
	alice := alice(t)
	bob := bob(t)
	randy := dRand(t, 7)

	t.Run("empty message", func(t *testing.T) {
		msg := NewMessage(randy)
		err := msg.Sign(alice) // alice signs it
		assert.ErrorContains(t, err, "neither encrypted nor plain")
	})

	t.Run("happy path", func(t *testing.T) {
		msg := NewMessage(randy)
		msg.PlainText = []byte("hello world")
		err := msg.Sign(alice)
		assert.NoError(t, err)
		good := msg.Verify(alice.PublicKey().Signing(), bob) // bob verifies it
		assert.True(t, good)
	})

}

func TestMessage_Validate(t *testing.T) {
	msg := NewMessage(nil)
	err := msg.Validate()
	assert.Error(t, err)
	msg.Nonce = []byte("123")
	err = msg.Validate()
	assert.ErrorContains(t, err, "neither encrypted nor plain")
	msg.PlainText = []byte("hello world")
	assert.True(t, msg.IsPlain())
	assert.False(t, msg.IsEncrypted())
	msg.CipherText = []byte("i am cipher-text")
	err = msg.Validate()
	assert.True(t, msg.IsPlain())
	assert.True(t, msg.IsEncrypted())
	assert.Error(t, err)
	msg.PlainText = nil
	msg.Nonce = nil
	err = msg.Validate()
	assert.ErrorContains(t, err, "no nonce")
	msg.PlainText = []byte("hello world")
	msg.CipherText = nil
	msg.Signature = []byte("i am a signature")
}

func TestMessage_Digest(t *testing.T) {

	randy := dRand(t, 7)
	msg := NewMessage(randy)

	t.Run("happy path", func(t *testing.T) {
		msg.PlainText = []byte("hello world")
		dig, err := msg.Digest()
		assert.NoError(t, err)
		assert.Equal(t, "07070707070707070707070768656c6c6f20776f726c64e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex.EncodeToString(dig))
	})

	t.Run("encrypted message", func(t *testing.T) {
		alice := alice(t)
		bob := bob(t)
		err := msg.Encrypt(randy, bob.PublicKey(), alice)
		assert.NoError(t, err)
		dig, err := msg.Digest()
		assert.NoError(t, err)
		assert.Equal(t, "0707070707070707070707074d8c17f1ec5b98a761706549bdff277d00944c28bf4f5bca132922e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex.EncodeToString(dig))
	})

}

func TestMessage_Serialize(t *testing.T) {

	t.Run("simple plain", func(t *testing.T) {
		msg1 := NewMessage(nil)
		msg1.PlainText = []byte("hello world")
		bin := msg1.Serialize()
		msg2 := new(Message)
		msg2.Deserialize(bin)
		assert.Equal(t, msg1.PlainText, msg2.PlainText)
	})

	t.Run("bad binary", func(t *testing.T) {
		assert.Panics(t, func() {
			msg3 := new(Message)
			msg3.Deserialize([]byte("this is not valid binary encoding."))
		})
	})

}

func FuzzMessage_Serialize(f *testing.F) {
	f.Add(
		[]byte("plain text"),
		[]byte("cipher text"),
		[]byte("AAD"),
		[]byte("nonce"),
		[]byte("ephemeral key"),
		[]byte("signature"),
	)
	f.Fuzz(func(t *testing.T, plain []byte, ciph []byte, nonce []byte, aad []byte, sig []byte, eph []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Error(r)
			}
		}()
		m := new(Message)
		m.PlainText = plain
		m.Nonce = nonce
		m.CipherText = ciph
		m.Signature = sig
		m.AAD = aad
		m.EphemeralKey = eph
		_ = m.Serialize()
	})
}

func TestAsBytes(t *testing.T) {

	t.Run("Byter", func(t *testing.T) {
		d := deterministicReader(4)
		k := delphi.NewKey(d)
		a, err := asBytes(k)
		assert.NoError(t, err)
		assert.Equal(t, k.Bytes(), a)
	})

	t.Run("plain old byte-slice", func(t *testing.T) {
		b1 := []byte("hello world")
		b2, err := asBytes(b1)
		assert.NoError(t, err)
		assert.Equal(t, b1, b2)
	})

	t.Run("custom type whose underlying type is a byte-slice", func(t *testing.T) {
		type custard []byte
		b1 := custard("hello world")
		b2, err := asBytes(b1)
		assert.NoError(t, err)
		assert.ElementsMatch(t, b1, b2)
	})

	t.Run("custom type whose underlying type is something else", func(t *testing.T) {
		type custard string
		b1 := custard("hello world")
		b2, err := asBytes(b1)
		assert.Error(t, err)
		assert.Nil(t, b2)
	})

	t.Run("a binaryMarshaler", func(t *testing.T) {
		t1 := time.Date(2023, 12, 25, 15, 30, 45, 123456789, time.UTC)
		data, err := asBytes(t1)
		assert.NoError(t, err)
		assert.NotEmpty(t, data)
		var t2 time.Time
		err = t2.UnmarshalBinary(data)
		assert.NoError(t, err)
		assert.Equal(t, t1, t2)
	})

}

func TestMessage_MustValidate(t *testing.T) {
	msg := NewMessage(nil)
	assert.Panics(t, func() {
		msg.MustValidate()
	})
}
