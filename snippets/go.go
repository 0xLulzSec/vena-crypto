// go get golang.org/x/crypto
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"

	"golang.org/x/crypto/pbkdf2"
)

var aad = []byte("vena-tools-v1")

func gcm(password string, salt []byte) cipher.AEAD {
	key := pbkdf2.Key([]byte(password), salt, 600000, 32, sha256.New)
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	return g
}

func Encrypt(password, plaintext string) string {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	sealed := gcm(password, salt).Seal(nil, nonce, []byte(plaintext), aad)
	payload := append(append(salt, nonce...), sealed...)
	return base64.StdEncoding.EncodeToString(payload)
}

func Decrypt(password, payloadB64 string) (string, error) {
	payload, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", err
	}
	salt, nonce, sealed := payload[:16], payload[16:28], payload[28:]
	plain, err := gcm(password, salt).Open(nil, nonce, sealed, aad)
	return string(plain), err
}
