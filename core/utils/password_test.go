package utils

import "testing"

func TestPasswordAndGCM(t *testing.T) {
	hash, err := HashPassword("secret")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if !VerifyPassword("secret", hash) || VerifyPassword("Secret", hash) || VerifyPassword("secret", "junk") {
		t.Error("VerifyPassword() accepts or refuses the wrong input")
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := AESGCMEncrypt("payload", key)
	if err != nil {
		t.Fatalf("AESGCMEncrypt() error = %v", err)
	}
	if got, err := AESGCMDecrypt(sealed, key); err != nil || got != "payload" {
		t.Errorf("AESGCMDecrypt() = %q, %v", got, err)
	}
	altered := []byte(sealed)
	altered[len(altered)-1] ^= 1
	if _, err := AESGCMDecrypt(string(altered), key); err == nil {
		t.Error("altered ciphertext was accepted")
	}
}
