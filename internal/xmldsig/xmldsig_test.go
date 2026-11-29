package xmldsig

import (
	"os"
	"strings"
	"testing"

	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

func lotl(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/eu/eu-lotl.xml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func verify(s string) (*Result, error) {
	doc, err := xmltree.Parse([]byte(s))
	if err != nil {
		return nil, err
	}
	return Verify(doc)
}

func TestLOTL(t *testing.T) {
	r, err := verify(lotl(t))
	if err != nil {
		t.Fatal(err)
	}
	if r.Signer.Subject.CommonName != "EUROPEAN COMMISSION" || r.References != 2 || r.SigningTime.IsZero() {
		t.Errorf("%s %d %s", r.Signer.Subject, r.References, r.SigningTime)
	}
}

func TestTampering(t *testing.T) {
	doc := lotl(t)
	once := func(old, new string) string {
		if !strings.Contains(doc, old) {
			t.Fatalf("%q not in the LOTL", old)
		}
		return strings.Replace(doc, old, new, 1)
	}
	sigStart := strings.Index(doc, "<ds:Signature")
	sigEnd := strings.Index(doc, "</ds:Signature>") + len("</ds:Signature>")
	sig := doc[sigStart:sigEnd]
	// The SignedProperties' Id, and the value of the signature.
	spID := sig[strings.Index(sig, `<xades:SignedProperties Id="`)+len(`<xades:SignedProperties Id="`):]
	spID = spID[:strings.IndexByte(spID, '"')]
	// The signature value with its first character changed.
	sv := sigStart + strings.Index(sig, "<ds:SignatureValue")
	sv += strings.IndexByte(doc[sv:], '>') + 1
	flipped := "A"
	if doc[sv] == 'A' {
		flipped = "B"
	}
	badValue := doc[:sv] + flipped + doc[sv+1:]
	for name, c := range map[string]struct {
		doc, err string
	}{
		"a changed sequence number": {once("<TSLSequenceNumber>398</TSLSequenceNumber>", "<TSLSequenceNumber>399</TSLSequenceNumber>"), "digest of the document"},
		"a changed URL":             {once("https://tsl.belgium.be/tsl-be.xml", "https://tsl.belgium.example/tsl-be.xml"), "digest of the document"},
		"a changed signature value": {badValue, "signature value"},
		"no signature":              {doc[:sigStart] + doc[sigEnd:], "not signed"},
		"two signatures":            {doc[:sigEnd] + sig + doc[sigEnd:], "2 ds:Signature"},
		// The signature moved into a child element still digests the same document, but no
		// longer envelops it from the top.
		"the signature moved down": {strings.Replace(doc[:sigStart]+doc[sigEnd:], "</SchemeInformation>", sig+"</SchemeInformation>", 1), "not a child of the document element"},
		// The duplicate is inside the Signature, which the whole-document reference leaves
		// out, so that digest still matches: which element the reference means is ambiguous.
		"a duplicated Id": {once("</ds:Signature>", `<ds:Object><x Id="`+spID+`"/></ds:Object></ds:Signature>`), "2 elements have the Id"},
		// Anything added to the signed content breaks the whole-document digest.
		"an element added":                       {once("<SchemeInformation>", `<SchemeInformation><x/>`), "digest of the document"},
		"the SignedProperties reference removed": {removeSecondReference(doc), "SignedProperties"},
		// Only the SignedProperties left signed: nothing of the list itself would be.
		"the whole-document reference removed":  {removeFirstReference(doc), "no reference covers the whole document"},
		"a certificate added before the signer": {strings.Replace(doc, "<ds:X509Data><ds:X509Certificate>", "<ds:X509Data><ds:X509Certificate>"+otherCert+"</ds:X509Certificate><ds:X509Certificate>", 1), ""},
		"SHA-1":                                 {strings.Replace(doc, `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>`, `<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>`, 1), "digest method"},
		"an external reference":                 {once(`<ds:Reference Id="ref-enveloped-signature" URI="">`, `<ds:Reference Id="ref-enveloped-signature" URI="https://example.com/x">`), "not a reference within the document"},
	} {
		_, err := verify(c.doc)
		switch {
		case name == "a certificate added before the signer":
			// The signer is found by the XAdES digest, not by position: still valid.
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case c.err == "" && err == nil:
			t.Errorf("%s: accepted", name)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func removeFirstReference(doc string) string {
	first := strings.Index(doc, "<ds:Reference")
	end := first + strings.Index(doc[first:], "</ds:Reference>") + len("</ds:Reference>")
	return doc[:first] + doc[end:]
}

func removeSecondReference(doc string) string {
	first := strings.Index(doc, "<ds:Reference")
	second := first + 1 + strings.Index(doc[first+1:], "<ds:Reference")
	end := second + strings.Index(doc[second:], "</ds:Reference>") + len("</ds:Reference>")
	return doc[:second] + doc[end:]
}

// otherCert is a certificate from the LOTL itself (a pointer's), not the signer's.
var otherCert = func() string {
	b, _ := os.ReadFile("../../testdata/eu/eu-lotl.xml")
	s := string(b)
	i := strings.Index(s, "<X509Certificate>") + len("<X509Certificate>")
	return s[i : i+strings.Index(s[i:], "</X509Certificate>")]
}()
