package delphi

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
	"oracle2/message"
)

type KeyPair [2]Key

func (kp KeyPair) Bytes() []byte {
	kp.MustBeValid()
	return append(kp[0].Bytes(), kp[1].Bytes()...)
}

func (kp KeyPair) MustBeValid() {
	kp[0].MustBeValid()
	kp[1].MustBeValid()
}

func (kp KeyPair) Write(p []byte) (int, error) {

	const keySize = subKeySize * 2

	if len(p) < keySize*2 {
		return 0, io.ErrShortWrite
	}
	_, err := kp[0].Write(p[:keySize])
	if err != nil {
		return 0, err
	}
	_, err = kp[1].Write(p[keySize : keySize*2])
	if err != nil {
		return 0, err
	}
	return keySize * 2, nil
}

// NewKeyPair generates valid ed25519 and X25519 keys
func NewKeyPair(randy io.Reader) KeyPair {

	/**
	 * Layout:
	 *	1st 32 bytes:	public	encryption key
	 *	2nd 32 bytes:	public	signing	key
	 *	3rd 32 bytes:	private encryption key
	 *	4th 32 bytes:	private signing key
	 **/

	//	encryption keys
	ed := ecdh.X25519()
	encryptionPriv, err := ed.GenerateKey(randy)
	if err != nil {
		panic(err)
	}
	encryptionPub := encryptionPriv.PublicKey()

	//	signing keys
	signPub, signPriv, err := ed25519.GenerateKey(randy)
	if err != nil {
		panic(err)
	}

	priv := PrivateKey{
		SubKey(encryptionPriv.Bytes()),
		SubKey(signPriv[:subKeySize]),
	}

	pub := PublicKey{
		SubKey(encryptionPub.Bytes()),
		SubKey(signPub),
	}

	kp := KeyPair{
		Key(pub),
		Key(priv),
	}

	return kp
}

func (kp KeyPair) PublicKey() PublicKey {
	return PublicKey(kp[0])
}

func (kp KeyPair) PrivateKey() PrivateKey {
	return PrivateKey(kp[1])
}

// A PrivateSigningKey is contains both private and public key material. That's just how ed25519 works
func (kp KeyPair) PrivateSigningKey() Key {
	bin1 := kp.PrivateKey().Signing().Bytes()
	bin2 := kp.PublicKey().Signing().Bytes()
	k := new(Key)
	k.Write(append(bin1, bin2...))
	return *k
}

// String is a hex representation of the key.
func (kp KeyPair) String() string {
	kp.MustBeValid()
	return hex.EncodeToString(kp.Bytes())
}

// This satisfies crypto.Signer and crypto.Decrypter.
//func (k KeyPair) Public() crypto.PublicKey {
//	return k[0]
//}

// Sign signs a digest. This satisfies crypto.Signer.
//func (k KeyPair) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
//	privkey := ed25519.PrivateKey(k.PrivateKey().Signing().Bytes())
//	sig := ed25519.Sign(privkey, digest)
//	return sig, nil
//}

//var _ crypto.Signer = (*KeyPair)(nil)
//
//var _ crypto.Decrypter = (*KeyPair)(nil)
//
//type Encrypter interface {
//	Encrypt(rand io.Reader, msg []byte, opts any) ([]byte, error)
//}
//
//func (k KeyPair) Encrypt(rand io.Reader, plainTxt []byte, recipient crypto.PublicKey, opts any) ([]byte, error) {
//	msg, ok := opts.(Message)
//
//}

var _ crypto.Decrypter = KeyPair{}

func (kp KeyPair) Public() crypto.PublicKey {
	//TODO implement me
	//panic("implement me")
	return kp.PublicKey()
}

func (kp KeyPair) Decrypt(_ io.Reader, msg []byte, cryptoOpts crypto.DecrypterOpts) (plaintext []byte, err error) {
	opts, ok := cryptoOpts.(message.DecrypterOpts)
	if !ok {
		return nil, fmt.Errorf("invalid options")
	}
	sharedSec, err := extractSharedSecret(
		opts.EphemeralKey,
		kp.PrivateKey().Encryption().Bytes(),
		kp.PublicKey().Encryption().Bytes())
	plaintext, err = decrypt(sharedSec, msg, opts.Nonce, opts.AAD)
	return plaintext, err
}

func (kp KeyPair) decryptMessage(msg *message.Message) error {

	sharedSec, err := extractSharedSecret(
		msg.EphemeralKey,
		k.PrivateKey().Encryption().Bytes(),
		k.PublicKey().Encryption().Bytes())

	plain, err := decrypt(sharedSec, msg.PlainText, msg.Nonce, msg.AAD)
	if err != nil {
		return err
	}

	return nil
}
