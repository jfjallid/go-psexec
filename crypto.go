// MIT License
//
// # Copyright (c) 2026 Jimmy Fjällid
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"crypto/aes"
	"crypto/cipher"
	srand "crypto/rand"
	"crypto/sha1"
	"fmt"
)

func newEncryptor(sessionKey []byte) (*encryptor, error) {
	enc := &encryptor{}
	var err error
	enc.block, err = aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}
	enc.key = make([]byte, len(sessionKey))
	copy(enc.key, sessionKey)
	return enc, nil
}

func (e *encryptor) encrypt(data []byte) (ciphertext []byte, err error) {
	cbc := cipher.NewCBCEncrypter(e.block, make([]byte, e.block.BlockSize()))
	plaintext := pkcs7Pad(data, cbc.BlockSize())
	ciphertext = make([]byte, len(plaintext))
	cbc.CryptBlocks(ciphertext, plaintext)
	return
}

func (e *encryptor) decrypt(data []byte) (plaintext []byte, err error) {
	d := cipher.NewCBCDecrypter(e.block, make([]byte, e.block.BlockSize()))
	plaintext = make([]byte, len(data))
	d.CryptBlocks(plaintext, data)
	plaintext, err = unpadd(plaintext, d.BlockSize())
	return
}

// GenerateChallenge creates 16 random bytes for the v2.43 key file.
// Returns challenge_a (first 8) and challenge_b (second 8) separately.
func GenerateChallenge() (challengeA, challengeB [8]byte, err error) {
	var buf [16]byte
	if _, err = srand.Read(buf[:]); err != nil {
		return
	}
	copy(challengeA[:], buf[:8])
	copy(challengeB[:], buf[8:])
	return
}

// Microsoft CryptDeriveKey with SHA-1 and AES-256:
// Found string "Sysinternals Rocks" in exe which looked like a Salt.
//  1. hash_val = SHA-1(session_key || "Sysinternals Rocks\0")
//  2. buf1 = 64×0x36, XOR first 20 bytes with hash_val
//     buf2 = 64×0x5C, XOR first 20 bytes with hash_val
//  3. key  = (SHA-1(buf1) || SHA-1(buf2))[:32]
func DeriveAESKey(smbSessionKey []byte) ([]byte, error) {
	if len(smbSessionKey) != 16 {
		return nil, fmt.Errorf("session key must be 16 bytes, got %d", len(smbSessionKey))
	}

	h := sha1.New()
	h.Write(smbSessionKey)
	h.Write(append([]byte(Salt), 0))
	hashVal := h.Sum(nil)

	buf1 := make([]byte, 64)
	buf2 := make([]byte, 64)
	for i := range buf1 {
		buf1[i] = 0x36
		buf2[i] = 0x5C
	}
	for i := 0; i < len(hashVal); i++ {
		buf1[i] ^= hashVal[i]
		buf2[i] ^= hashVal[i]
	}

	h1 := sha1.New()
	h1.Write(buf1)
	derived1 := h1.Sum(nil)

	h2 := sha1.New()
	h2.Write(buf2)
	derived2 := h2.Sum(nil)

	combined := append(derived1, derived2...)
	return combined[:32], nil
}
