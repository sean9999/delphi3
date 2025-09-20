package message

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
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
		_, _ = randy.Read(nonce)
		msg.Nonce = nonce
	}
	return &msg
}

var ErrBadMessage = errors.New("bad message")

// Validate cheks a Message to see if it looks right.
func (msg *Message) Validate() error {
	if msg.IsPlain() && msg.IsEncrypted() {
		return fmt.Errorf("%w. both encrypted and plain", ErrBadMessage)
	}
	if !msg.IsPlain() && !msg.IsEncrypted() {
		return fmt.Errorf("%w. neither encrypted nor plain", ErrBadMessage)
	}
	if msg.IsEncrypted() && msg.Nonce == nil {
		return fmt.Errorf("%w. encrypted data, but no nonce", ErrBadMessage)
	}
	if msg.Signature != nil && msg.Nonce == nil {
		return fmt.Errorf("%w. signature, but no nonce", ErrBadMessage)
	}
	return nil
}

func (msg *Message) MustValidate() {
	err := msg.Validate()
	if err != nil {
		panic(err)
	}
}

func (msg *Message) Digest() ([]byte, error) {
	err := msg.Validate()
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	sum := make([]byte, 0)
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
	//	since we know what a message is made of, we know that msgpack.Marshal will always pass
	//	TODO: test this assumption using fuzzing
	b, _ := msgpack.Marshal(msg)
	return b
}

func (msg *Message) Deserialize(b []byte) {
	err := msgpack.Unmarshal(b, msg)
	if err != nil {
		panic(err)
	}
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
	if ok {
		return marshaller.MarshalBinary()
	}
	//	encode directly to binary and hope for the best
	buf := new(bytes.Buffer)
	err := binary.Write(buf, binary.LittleEndian, thing)
	return buf.Bytes(), err
}

func (msg *Message) Decrypt(recipient crypto.Decrypter) error {

	opts := map[string][]byte{
		"EphemeralKey": msg.EphemeralKey,
		"Nonce":        msg.Nonce,
		"AAD":          msg.AAD,
	}

	plainText, err := recipient.Decrypt(nil, msg.CipherText, opts)
	if err != nil {
		return err
	}
	msg.PlainText = plainText
	msg.CipherText = nil
	return nil
}

type SymmetricEncrypter interface {
	SymmetricEncrypt([]byte, []byte, []byte, []byte) ([]byte, error)
	GenerateSharedSecret(io.Reader, crypto.PublicKey) ([]byte, []byte, error)
}

func (msg *Message) Encrypt(randy io.Reader, recipient crypto.PublicKey, e SymmetricEncrypter) error {

	sec, eph, err := e.GenerateSharedSecret(randy, recipient)
	if err != nil {
		return fmt.Errorf("could not encrypt. %w", err)
	}
	cipherText, err := e.SymmetricEncrypt(sec, msg.PlainText, msg.Nonce, msg.AAD)
	if err != nil {
		return fmt.Errorf("could not encrypt. %w", err)
	}
	msg.EphemeralKey = eph
	msg.CipherText = cipherText
	msg.PlainText = nil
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

type Verifier interface {
	Verify(pubKey crypto.PublicKey, digest []byte, signature []byte) bool
}

func (msg *Message) Verify(pubKey crypto.PublicKey, v Verifier) bool {
	digest, err := msg.Digest()
	if err != nil {
		return false
	}
	return v.Verify(pubKey, digest, msg.Signature)
}

//
//func (msg *Message) VerifyBad(pubKey crypto.PublicKey) bool {
//	pubBytes, err := asBytes(pubKey)
//	if err != nil {
//		return false
//	}
//	if msg.Signature == nil {
//		return false
//	}
//	digest, err := msg.Digest()
//	if err != nil {
//		return false
//	}
//	return ed25519.Verify(pubBytes, digest, msg.Signature)
//}

func (msg *Message) IsEncrypted() bool {
	return msg.CipherText != nil
}

func (msg *Message) IsPlain() bool {
	return msg.PlainText != nil
}
