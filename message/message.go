package message

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding"
	"errors"
	"io"

	"github.com/vmihailenco/msgpack/v5"
	"golang.org/x/crypto/chacha20poly1305"
)

type Message struct {
	PlainText    []byte `json:"plain,omitempty" msgpack:"plain,omitempty"`
	CipherText   []byte `json:"ciph,omitempty" msgpack:"ciph,omitempty"`
	AAD          []byte `json:"aad,omitempty" msgpack:"aad,omitempty"`
	Nonce        []byte `json:"nonce,omitempty" msgpack:"nonce,omitempty"`
	EphemeralKey []byte `json:"eph,omitempty" msgpack:"eph,omitempty"`
	Signature    []byte `json:"sig,omitempty" msgpack:"sig,omitempty"`
}

func NewMessage(randy io.Reader) *Message {

	msg := Message{}
	if randy != nil {
		nonce := make([]byte, chacha20poly1305.NonceSize)
		randy.Read(nonce)
		msg.Nonce = nonce
	}
	return &msg
}

func (msg *Message) Check() error {
	if msg.Nonce == nil {
		return errors.New("message has no nonce")
	}
	if msg.IsPlain() && msg.IsEncrypted() {
		return errors.New("message is both encrypted and plain")
	}
	return nil
}

func (msg *Message) Digest() ([]byte, error) {
	err := msg.Check()
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	sum := make([]byte, 0, len(msg.PlainText)+len(msg.CipherText)+len(msg.Nonce))
	sum = append(sum, msg.Nonce...)
	if msg.IsEncrypted() {
		sum = append(sum, msg.CipherText...)
	} else {
		sum = append(sum, msg.PlainText...)
	}
	sum = append(sum, msg.AAD...)
	return hash.Sum(sum), nil
}

func (msg *Message) Serialize() []byte {
	b, err := msgpack.Marshal(msg)
	if err != nil {
		panic(err)
	}
	return b
}

func (msg *Message) Deserialize(b []byte) {
	err := msgpack.Unmarshal(b, msg)
	if err != nil {
		panic(err)
	}
}

func (msg *Message) Encrypt(randy io.Reader, recipient PublicKey) error {

	if msg.Nonce == nil {
		return errors.New("message has no nonce")
	}
	if msg.IsEncrypted() {
		return errors.New("message is already encrypted")
	}

	sec, eph, err := generateSharedSecret(recipient.Encryption().Bytes(), randy)
	msg.EphemeralKey = eph

	cipherText, err := encrypt(sec, msg.PlainText, msg.Nonce, msg.AAD)
	if err != nil {
		return err
	}

	msg.CipherText = cipherText
	msg.PlainText = nil

	return nil
}

// asBytes takes a thing and returns it as a byte-slice, or error.
func asBytes(thing any) ([]byte, error) {
	data, ok := thing.([]byte)
	if ok {
		return data, nil
	}
	byter, ok := thing.(interface {
		Bytes() []byte
	})
	if ok {
		return byter.Bytes(), nil
	}
	marshaller, ok := thing.(encoding.BinaryMarshaler)
	data, err := marshaller.MarshalBinary()
	return data, err
}

type DecrypterOpts struct {
	EphemeralKey []byte
	Nonce        []byte
	AAD          []byte
}

func (msg *Message) Decrypt(recipient crypto.Decrypter) error {
	opts := DecrypterOpts{
		EphemeralKey: msg.EphemeralKey,
		Nonce:        msg.Nonce,
		AAD:          msg.AAD,
	}
	plainText, err := recipient.Decrypt(nil, msg.CipherText, opts)
	if err != nil {
		return err
	}
	msg.PlainText = plainText
	msg.CipherText = nil
	return nil
}

func (msg *Message) Sign(signer crypto.Signer) error {
	dig, err := msg.Digest()
	if err != nil {
		return err
	}
	sig, err := signer.Sign(nil, dig, nil)
	if err != nil {
		return err
	}
	msg.Signature = sig
	return nil
}

func (msg *Message) SignMessageKillMe(kp KeyPair) error {
	digest, err := msg.Digest()
	if err != nil {
		return err
	}

	bin := kp.PrivateSigningKey().Bytes()
	sig := ed25519.Sign(bin, digest)
	msg.Signature = sig
	return nil
}

func (msg *Message) Verify(pub PublicKey) bool {
	if msg.Signature == nil {
		return false
	}
	digest, err := msg.Digest()
	if err != nil {
		return false
	}
	return ed25519.Verify(pub.Signing().Bytes(), digest, msg.Signature)
}

func (msg *Message) IsEncrypted() bool {
	return msg.CipherText != nil
}

func (msg *Message) IsPlain() bool {
	return msg.PlainText != nil
}
