package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
)

func TestSignatureKinds(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	data := []byte("<ds:SignedInfo>...</ds:SignedInfo>")
	d := sha256.Sum256(data)
	pss, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	pkcs1, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	if err := verifySignature(&k.PublicKey, "pss", crypto.SHA256, data, pss); err != nil {
		t.Errorf("PSS: %v", err)
	}
	if err := verifySignature(&k.PublicKey, "rsa", crypto.SHA256, data, pkcs1); err != nil {
		t.Errorf("PKCS #1: %v", err)
	}
	if verifySignature(&k.PublicKey, "pss", crypto.SHA256, data, pkcs1) == nil || verifySignature(&k.PublicKey, "rsa", crypto.SHA256, data, pss) == nil {
		t.Error("PSS and PKCS #1 v1.5 confused")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r, s, _ := ecdsa.Sign(rand.Reader, ec, d[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	if err := verifySignature(&ec.PublicKey, "ecdsa", crypto.SHA256, data, sig); err != nil {
		t.Errorf("ECDSA: %v", err)
	}
	if err := verifySignature(&ec.PublicKey, "ecdsa", crypto.SHA256, data, sig[1:]); err == nil {
		t.Error("a 63-byte ECDSA signature")
	}
	if err := verifySignature(&ec.PublicKey, "rsa", crypto.SHA256, data, sig); err == nil {
		t.Error("an RSA method with an EC key")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if err := verifySignature(&small.PublicKey, "rsa", crypto.SHA256, data, pkcs1); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("1024-bit RSA: %v", err)
	}
}

// A certificate whose key algorithm is id-RSASSA-PSS, which crypto/x509 leaves unread.
func TestPSSKey(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	spki := func(oid asn1.ObjectIdentifier) []byte {
		key, _ := asn1.Marshal(struct {
			N *big.Int
			E int
		}{k.N, k.E})
		b, _ := asn1.Marshal(struct {
			Algorithm struct{ OID asn1.ObjectIdentifier }
			Key       asn1.BitString
		}{struct{ OID asn1.ObjectIdentifier }{oid}, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
		return b
	}
	got, err := PublicKey(&x509.Certificate{RawSubjectPublicKeyInfo: spki(oidRSAPSS)})
	if err != nil || !got.(*rsa.PublicKey).Equal(&k.PublicKey) {
		t.Fatalf("%v", err)
	}
	// Any other algorithm crypto/x509 did not read is refused.
	if _, err := PublicKey(&x509.Certificate{RawSubjectPublicKeyInfo: spki(asn1.ObjectIdentifier{1, 2, 3})}); err == nil {
		t.Error("an unknown key algorithm read as RSA")
	}
	if _, err := PublicKey(&x509.Certificate{RawSubjectPublicKeyInfo: []byte{1, 2}}); err == nil {
		t.Error("junk read as a key")
	}
}
