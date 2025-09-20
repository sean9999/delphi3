package delphi

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// A Key is either public or private. It combines encryption and signing sub-keys
type Key [2]SubKey

var ZeroKey Key

type PublicKey Key
type PrivateKey Key

func (k Key) MustBeValid() {
	if k == ZeroKey {
		panic("zero key")
	}
}

func (k Key) Bytes() []byte {
	return append(k[0][:], k[1][:]...)
}

func (k PrivateKey) Encryption() SubKey {
	return SubKey(k[0][:])
}

func (k PublicKey) Encryption() SubKey {
	return SubKey(k[0][:])
}

func (k PublicKey) Signing() SubKey {
	return SubKey(k[1][:])
}

func (k PublicKey) Bytes() []byte {
	return Key(k).Bytes()
}

func (k PrivateKey) Signing() SubKey {
	return SubKey(k[1][:])
}

func (k *Key) Write(p []byte) (int, error) {
	//if len(p) == 0 {
	//	return 0, io.EOF
	//}
	sizeShouldBe := 2 * subKeySize
	if len(p) < sizeShouldBe {
		return 0, fmt.Errorf("size should be %d, but we got %d", sizeShouldBe, len(p))
	}
	copy(k[0][:], p[:subKeySize])
	copy(k[1][:], p[subKeySize:subKeySize*2])
	return subKeySize * 2, nil
}

var ErrWrongSize = errors.New("wrong size")
var ErrZeroKey = errors.New("zero key")

func (k Key) Read(p []byte) (int, error) {
	k.MustBeValid()
	sizeShouldBe := 2 * subKeySize
	if len(p) < sizeShouldBe {
		return 0, fmt.Errorf("%w. Should be %d, but we got %d", ErrWrongSize, sizeShouldBe, len(p))
	}
	i := copy(p[:subKeySize], k[0][:])
	j := copy(p[subKeySize:], k[1][:])
	return i + j, io.EOF
}

func (k Key) Equal(j Key) bool {
	return bytes.Equal(k.Bytes(), j.Bytes())
}

func (k Key) String() string {
	return fmt.Sprintf("%x%x", k[0][:], k[1][:])
}

func KeyFromString(s string) (Key, error) {
	bin, err := hex.DecodeString(s)
	if err != nil {
		return ZeroKey, fmt.Errorf("could not decode string into key: %w", err)
	}
	return KeyFromBytes(bin)
}

func KeyFromBytes(b []byte) (Key, error) {
	if len(b) != subKeySize*2 {
		return ZeroKey, fmt.Errorf("invalid key size, expected %d, got %d", subKeySize*2, len(b))
	}
	k := &Key{}
	_, err := k.Write(b)
	if err != nil {
		return ZeroKey, fmt.Errorf("could not create key from bytes. %w", err)
	}
	if k.Equal(ZeroKey) {
		return ZeroKey, ErrZeroKey
	}
	return *k, nil
}

func NewKey(randy io.Reader) Key {
	k := Key{}
	if randy != nil {
		randy.Read(k[0][:])
		randy.Read(k[1][:])
	}
	return k
}
