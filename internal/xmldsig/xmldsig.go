// Package xmldsig verifies an enveloped XML Signature (XML Signature Syntax and Processing
// 1.1) with XAdES signing-certificate properties (ETSI EN 319 132-1), as trusted lists are
// signed: one Signature, a child of the document element, whose references cover the whole
// document and its own SignedProperties.
//
// It does not decide whom to trust: it reports the certificate that signed, and the caller
// compares it with the certificates it trusts for this document.
package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"

	"github.com/sriharifortitude/tlcheck/internal/c14n"
	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

const (
	NS        = "http://www.w3.org/2000/09/xmldsig#"
	XAdES132  = "http://uri.etsi.org/01903/v1.3.2#"
	Enveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	// SignedPropertiesType is the Type of the Reference to XAdES SignedProperties.
	SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties"
)

// SignatureMethods tlcheck verifies, with what they need. SHA-1 methods are refused.
var SignatureMethods = map[string]struct {
	Hash crypto.Hash
	Kind string // "rsa", "pss" or "ecdsa"
}{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":      {crypto.SHA256, "rsa"},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":      {crypto.SHA384, "rsa"},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":      {crypto.SHA512, "rsa"},
	"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": {crypto.SHA256, "pss"},
	"http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": {crypto.SHA384, "pss"},
	"http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": {crypto.SHA512, "pss"},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256":    {crypto.SHA256, "ecdsa"},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384":    {crypto.SHA384, "ecdsa"},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512":    {crypto.SHA512, "ecdsa"},
}

// DigestMethods tlcheck accepts.
var DigestMethods = map[string]func() hash.Hash{
	"http://www.w3.org/2001/04/xmlenc#sha256":       sha256.New,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": sha512.New384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       sha512.New,
}

// Result is a verified signature.
type Result struct {
	Signer          *x509.Certificate
	Certificates    []*x509.Certificate // all of KeyInfo's X509Data
	SignatureMethod string
	SigningTime     time.Time // XAdES SigningTime, zero if absent
	References      int
}

// Verify checks the document's signature.
func Verify(doc *xmltree.Node) (*Result, error) {
	root := doc.Root()
	var sigs []*xmltree.Node
	doc.Walk(func(n *xmltree.Node) {
		if n.Kind == xmltree.Element && n.URI == NS && n.Local == "Signature" {
			sigs = append(sigs, n)
		}
	})
	switch {
	case len(sigs) == 0:
		return nil, errors.New("the document is not signed (no ds:Signature)")
	case len(sigs) > 1:
		return nil, fmt.Errorf("the document holds %d ds:Signature elements; a trusted list has one", len(sigs))
	case sigs[0].Parent != root:
		return nil, errors.New("the ds:Signature is not a child of the document element, so it does not envelop the document")
	}
	sig := sigs[0]
	si := sig.Child(NS, "SignedInfo")
	if si == nil {
		return nil, errors.New("the signature has no SignedInfo")
	}
	cm := si.Child(NS, "CanonicalizationMethod")
	copt, err := canonOptions(cm)
	if err != nil {
		return nil, fmt.Errorf("SignedInfo's CanonicalizationMethod: %v", err)
	}
	sm, _ := si.Child(NS, "SignatureMethod").Attr("Algorithm")
	method, ok := SignatureMethods[sm]
	if !ok {
		return nil, fmt.Errorf("the signature method %q is not one tlcheck verifies", sm)
	}
	certs, err := keyInfo(sig)
	if err != nil {
		return nil, err
	}
	r := &Result{Certificates: certs, SignatureMethod: sm}

	// References: all must verify, one must cover the whole document with the enveloped
	// signature removed, and one must be the XAdES SignedProperties.
	var wholeDocument bool
	var signedProps *xmltree.Node
	for i, ref := range si.ChildrenNamed(NS, "Reference") {
		target, covers, err := reference(doc, sig, ref)
		if err != nil {
			return nil, fmt.Errorf("reference %d: %v", i+1, err)
		}
		r.References++
		wholeDocument = wholeDocument || covers
		if t, _ := ref.Attr("Type"); t == SignedPropertiesType {
			signedProps = target
		}
	}
	if !wholeDocument {
		return nil, errors.New("no reference covers the whole document (URI=\"\" with the enveloped-signature transform)")
	}

	signer, err := signingCertificate(sig, signedProps, certs)
	if err != nil {
		return nil, err
	}
	r.Signer = signer
	if st := signedProps.Path(XAdES132, "SignedSignatureProperties", "SigningTime"); st != nil {
		if t, err := time.Parse(time.RFC3339, st.Content()); err == nil {
			r.SigningTime = t
		}
	}

	value, err := base64.StdEncoding.DecodeString(stripSpace(sig.Child(NS, "SignatureValue").Content()))
	if err != nil {
		return nil, fmt.Errorf("the SignatureValue is not base64: %v", err)
	}
	signed := c14n.Canonicalize(si, copt)
	key, err := PublicKey(signer)
	if err != nil {
		return nil, err
	}
	if err := verifySignature(key, method.Kind, method.Hash, signed, value); err != nil {
		return nil, fmt.Errorf("the signature value, with the key of %s: %v", signer.Subject, err)
	}
	return r, nil
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

func canonOptions(cm *xmltree.Node) (c14n.Options, error) {
	alg, _ := cm.Attr("Algorithm")
	var o c14n.Options
	switch alg {
	case c14n.Exclusive:
		o.Exclusive = true
	case c14n.ExclusiveWithComments:
		o.Exclusive, o.Comments = true, true
	case c14n.Inclusive:
	case c14n.InclusiveWithComments:
		o.Comments = true
	default:
		return o, fmt.Errorf("%q is not a canonicalization tlcheck knows", alg)
	}
	if inc := cm.Child(c14n.Exclusive, "InclusiveNamespaces"); inc != nil && o.Exclusive {
		list, _ := inc.Attr("PrefixList")
		o.InclusivePrefixes = strings.Fields(list)
	}
	return o, nil
}

// reference resolves and digests one Reference. It returns the element referenced and
// whether the reference covers the whole document less the enveloped signature.
func reference(doc, sig, ref *xmltree.Node) (*xmltree.Node, bool, error) {
	uri, hasURI := ref.Attr("URI")
	var target *xmltree.Node
	switch {
	case !hasURI:
		return nil, false, errors.New("a Reference with no URI")
	case uri == "":
		target = doc
	case strings.HasPrefix(uri, "#") && !strings.HasPrefix(uri, "#xpointer("):
		var err error
		if target, err = doc.ByID(uri[1:]); err != nil {
			return nil, false, err
		}
	default:
		return nil, false, fmt.Errorf("the URI %q is not a reference within the document", uri)
	}
	// A same-document reference selects its node-set without comments (XML Signature
	// Section 4.4.3.3); a final canonicalization is inclusive unless a transform says
	// otherwise (Section 4.4.3.2).
	opt := c14n.Options{}
	enveloped := false
	for _, tr := range ref.Path(NS, "Transforms").ChildrenNamed(NS, "Transform") {
		alg, _ := tr.Attr("Algorithm")
		if alg == Enveloped {
			enveloped = true
			continue
		}
		o, err := canonOptions(tr)
		if err != nil {
			return nil, false, fmt.Errorf("transform: %v", err)
		}
		o.Comments = false
		opt = o
	}
	if enveloped {
		if !isAncestor(target, sig) {
			return nil, false, errors.New("the enveloped-signature transform on a reference that does not contain the signature")
		}
		opt.Exclude = sig
	} else if isAncestor(target, sig) {
		return nil, false, errors.New("a reference covers the signature itself without the enveloped-signature transform")
	}
	dm, _ := ref.Child(NS, "DigestMethod").Attr("Algorithm")
	h, ok := DigestMethods[dm]
	if !ok {
		return nil, false, fmt.Errorf("the digest method %q is not one tlcheck accepts", dm)
	}
	want, err := base64.StdEncoding.DecodeString(stripSpace(ref.Child(NS, "DigestValue").Content()))
	if err != nil {
		return nil, false, fmt.Errorf("the DigestValue is not base64: %v", err)
	}
	d := h()
	d.Write(c14n.Canonicalize(target, opt))
	if !bytes.Equal(d.Sum(nil), want) {
		where := "the document"
		if uri != "" {
			where = uri
		}
		return nil, false, fmt.Errorf("the digest of %s does not match: it was changed after signing", where)
	}
	return target, uri == "" && enveloped, nil
}

func isAncestor(a, n *xmltree.Node) bool {
	for x := n; x != nil; x = x.Parent {
		if x == a {
			return true
		}
	}
	return false
}

func keyInfo(sig *xmltree.Node) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, data := range sig.Path(NS, "KeyInfo").ChildrenNamed(NS, "X509Data") {
		for _, c := range data.ChildrenNamed(NS, "X509Certificate") {
			der, err := base64.StdEncoding.DecodeString(stripSpace(c.Content()))
			if err != nil {
				return nil, fmt.Errorf("an X509Certificate is not base64: %v", err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("an X509Certificate: %v", err)
			}
			out = append(out, cert)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the signature's KeyInfo has no X509Certificate")
	}
	return out, nil
}

// signingCertificate finds the certificate that signed: the one XAdES SigningCertificate
// (or SigningCertificateV2) names by digest. The SignedProperties must be referenced, so
// that this binding is itself signed.
func signingCertificate(sig, signedProps *xmltree.Node, certs []*x509.Certificate) (*x509.Certificate, error) {
	if signedProps == nil {
		return nil, errors.New("no reference to XAdES SignedProperties, so the signing certificate is not bound to the signature")
	}
	if signedProps.URI != XAdES132 || signedProps.Local != "SignedProperties" || !isAncestor(sig, signedProps) {
		return nil, errors.New("the SignedProperties reference is not to the signature's own xades:SignedProperties")
	}
	ssp := signedProps.Child(XAdES132, "SignedSignatureProperties")
	sc := ssp.Child(XAdES132, "SigningCertificateV2")
	if sc == nil {
		sc = ssp.Child(XAdES132, "SigningCertificate")
	}
	if sc == nil {
		return nil, errors.New("the SignedProperties have no SigningCertificate")
	}
	for _, c := range sc.ChildrenNamed(XAdES132, "Cert") {
		cd := c.Child(XAdES132, "CertDigest")
		dm, _ := cd.Child(NS, "DigestMethod").Attr("Algorithm")
		h, ok := DigestMethods[dm]
		if !ok {
			return nil, fmt.Errorf("the signing certificate's digest method %q is not one tlcheck accepts", dm)
		}
		want, err := base64.StdEncoding.DecodeString(stripSpace(cd.Child(NS, "DigestValue").Content()))
		if err != nil {
			return nil, errors.New("the signing certificate's digest is not base64")
		}
		for _, cert := range certs {
			d := h()
			d.Write(cert.Raw)
			if bytes.Equal(d.Sum(nil), want) {
				return cert, nil
			}
		}
	}
	return nil, errors.New("no certificate in KeyInfo has the digest SigningCertificate gives")
}

var oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// PublicKey returns a certificate's key. crypto/x509 does not read a key whose algorithm
// is id-RSASSA-PSS (RFC 4055), which some signers' certificates use (the German trusted list's
// does); such a key is an RSA key (RFC 8017 RSAPublicKey) under a PSS algorithm identifier,
// and is read here.
func PublicKey(c *x509.Certificate) (crypto.PublicKey, error) {
	if c.PublicKey != nil {
		return c.PublicKey, nil
	}
	var spki struct {
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("the certificate's public key cannot be read: %v", err)
	}
	if !spki.Algorithm.OID.Equal(oidRSAPSS) {
		return nil, fmt.Errorf("the certificate's key algorithm %v is not one tlcheck reads", spki.Algorithm.OID)
	}
	var k struct {
		N *big.Int
		E int
	}
	if rest, err := asn1.Unmarshal(spki.Key.Bytes, &k); err != nil || len(rest) > 0 {
		return nil, errors.New("the certificate's RSASSA-PSS key is not an RSAPublicKey")
	}
	if k.N == nil || k.N.Sign() <= 0 || k.E < 3 || k.E%2 == 0 {
		return nil, errors.New("the certificate's RSASSA-PSS key is not a valid RSA key")
	}
	return &rsa.PublicKey{N: k.N, E: k.E}, nil
}

func verifySignature(key crypto.PublicKey, kind string, h crypto.Hash, data, sig []byte) error {
	d := h.New()
	d.Write(data)
	digest := d.Sum(nil)
	switch kind {
	case "rsa", "pss":
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("an RSA signature method with a key that is not RSA")
		}
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("the RSA key has %d bits; at least 2048 are needed", k.N.BitLen())
		}
		var err error
		if kind == "rsa" {
			err = rsa.VerifyPKCS1v15(k, h, digest, sig)
		} else {
			// RFC 6931 Section 2.3.10: the salt is as long as the hash.
			err = rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return errors.New("it does not verify")
		}
		return nil
	case "ecdsa":
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("an ECDSA signature method with a key that is not EC")
		}
		// XML Signature 1.1 Section 6.4.3: r and s, each as long as the curve's order.
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("the ECDSA signature is %d bytes; on %s it is %d", len(sig), k.Curve.Params().Name, 2*size)
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return errors.New("it does not verify")
		}
		return nil
	}
	return errors.New("unknown signature kind")
}
