// Package tsl reads trusted lists as ETSI TS 119 612 (v2.x) defines them: the EU list of
// trusted lists (LOTL) and the Member States' trusted lists, their scheme information, the
// pointers from the LOTL to each list with the certificates allowed to sign it, and the
// trust service providers and services a list holds.
package tsl

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sriharifortitude/tlcheck/internal/xmldsig"
	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

const (
	NS    = "http://uri.etsi.org/02231/v2#"
	NSAdd = "http://uri.etsi.org/02231/v2/additionaltypes#"

	TypeLOTL     = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists"
	TypeEUList   = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"
	MimeXML      = "application/vnd.etsi.tsl+xml"
	StatusPrefix = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
	TypePrefix   = "http://uri.etsi.org/TrstSvc/Svctype/"
)

// List is a parsed and signature-verified trusted list.
type List struct {
	Doc        *xmltree.Node
	Version    string
	Sequence   string
	Type       string
	Territory  string
	Operator   string
	Issued     time.Time
	NextUpdate time.Time // zero if the list is closed (no next update)
	InfoURIs   []string  // SchemeInformationURI
	Pointers   []Pointer
	Providers  []Provider
	Signature  *xmldsig.Result
}

// Pointer is an OtherTSLPointer: where a list is published, and the certificates allowed to
// sign it.
type Pointer struct {
	Territory string
	Location  string
	MimeType  string
	Type      string
	Certs     []*x509.Certificate
}

type Provider struct {
	Name     string
	Services []Service
}

type Service struct {
	Type          string // the service type URI
	Name          string
	Status        string // the status URI
	StatusSince   time.Time
	Certs         [][]byte // the service's X509Certificates, DER, as the list gives them
	Unparsed      []string // why any of them could not be read as certificates
	History       []Status
	AdditionalSvc []string // ServiceInformationExtensions AdditionalServiceInformation URIs
}

type Status struct {
	Status string
	Since  time.Time
}

// Short returns the last part of a TS 119 612 URI: "CA/QC", "granted".
func Short(uri string) string {
	for _, p := range []string{TypePrefix, StatusPrefix} {
		if s, ok := strings.CutPrefix(uri, p); ok {
			return s
		}
	}
	return uri
}

// Parse reads a list and verifies its signature, without deciding whether its signer is
// trusted: that is the LOTL's (for a Member State's list) or the Official Journal's (for
// the LOTL) to say.
func Parse(data []byte) (*List, error) {
	doc, err := xmltree.Parse(data)
	if err != nil {
		return nil, err
	}
	root := doc.Root()
	if root.URI != NS || root.Local != "TrustServiceStatusList" {
		return nil, fmt.Errorf("the document is {%s}%s, not a TrustServiceStatusList (ETSI TS 119 612)", root.URI, root.Local)
	}
	sig, err := xmldsig.Verify(doc)
	if err != nil {
		return nil, fmt.Errorf("the list's signature: %v", err)
	}
	si := root.Child(NS, "SchemeInformation")
	if si == nil {
		return nil, errors.New("the list has no SchemeInformation")
	}
	l := &List{
		Doc:       doc,
		Signature: sig,
		Version:   si.Child(NS, "TSLVersionIdentifier").Content(),
		Sequence:  si.Child(NS, "TSLSequenceNumber").Content(),
		Type:      si.Child(NS, "TSLType").Content(),
		Territory: si.Child(NS, "SchemeTerritory").Content(),
		Operator:  name(si.Child(NS, "SchemeOperatorName")),
	}
	if l.Issued, err = date(si.Child(NS, "ListIssueDateTime").Content()); err != nil {
		return nil, fmt.Errorf("ListIssueDateTime: %v", err)
	}
	if nu := si.Path(NS, "NextUpdate", "dateTime"); nu != nil {
		if l.NextUpdate, err = date(nu.Content()); err != nil {
			return nil, fmt.Errorf("NextUpdate: %v", err)
		}
	}
	for _, u := range si.Path(NS, "SchemeInformationURI").ChildrenNamed(NS, "URI") {
		l.InfoURIs = append(l.InfoURIs, u.Content())
	}
	for _, p := range si.Path(NS, "PointersToOtherTSL").ChildrenNamed(NS, "OtherTSLPointer") {
		ptr, err := pointer(p)
		if err != nil {
			return nil, err
		}
		l.Pointers = append(l.Pointers, ptr)
	}
	for _, tsp := range root.Path(NS, "TrustServiceProviderList").ChildrenNamed(NS, "TrustServiceProvider") {
		pr := Provider{Name: name(tsp.Path(NS, "TSPInformation", "TSPName"))}
		for _, s := range tsp.Path(NS, "TSPServices").ChildrenNamed(NS, "TSPService") {
			svc, err := service(s)
			if err != nil {
				return nil, fmt.Errorf("provider %q: %v", pr.Name, err)
			}
			pr.Services = append(pr.Services, svc)
		}
		l.Providers = append(l.Providers, pr)
	}
	return l, nil
}

func date(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not an xsd:dateTime with a time zone", s)
	}
	return t, nil
}

// name returns a multilingual name in English if there is one, else the first.
func name(n *xmltree.Node) string {
	names := n.ChildrenNamed(NS, "Name")
	for _, x := range names {
		for _, a := range x.Attrs {
			if a.URI == xmltree.XMLNamespace && a.Local == "lang" && a.Value == "en" {
				return x.Content()
			}
		}
	}
	if len(names) > 0 {
		return names[0].Content()
	}
	return ""
}

// certs reads the certificates of ServiceDigitalIdentity elements; all must be certificates.
func certs(ids []*xmltree.Node) ([]*x509.Certificate, error) {
	ders, err := certDER(ids)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("a certificate: %v", err)
		}
		out = append(out, cert)
	}
	return out, nil
}

func certDER(ids []*xmltree.Node) ([][]byte, error) {
	var out [][]byte
	for _, sdi := range ids {
		for _, d := range sdi.ChildrenNamed(NS, "DigitalId") {
			c := d.Child(NS, "X509Certificate")
			if c == nil {
				continue // X509SubjectName, X509SKI and KeyValue identify, but are not certificates
			}
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Content()), ""))
			if err != nil {
				return nil, fmt.Errorf("a certificate is not base64: %v", err)
			}
			out = append(out, der)
		}
	}
	return out, nil
}

func pointer(p *xmltree.Node) (Pointer, error) {
	ptr := Pointer{Location: p.Child(NS, "TSLLocation").Content()}
	for _, oi := range p.Path(NS, "AdditionalInformation").ChildrenNamed(NS, "OtherInformation") {
		if t := oi.Child(NS, "SchemeTerritory"); t != nil {
			ptr.Territory = t.Content()
		}
		if t := oi.Child(NS, "TSLType"); t != nil {
			ptr.Type = t.Content()
		}
		if m := oi.Child(NSAdd, "MimeType"); m != nil {
			ptr.MimeType = m.Content()
		}
	}
	var err error
	ptr.Certs, err = certs(p.Path(NS, "ServiceDigitalIdentities").ChildrenNamed(NS, "ServiceDigitalIdentity"))
	if err != nil {
		return ptr, fmt.Errorf("the pointer to %s: %v", ptr.Location, err)
	}
	return ptr, nil
}

func service(s *xmltree.Node) (Service, error) {
	si := s.Child(NS, "ServiceInformation")
	svc := Service{
		Type:   si.Child(NS, "ServiceTypeIdentifier").Content(),
		Name:   name(si.Child(NS, "ServiceName")),
		Status: si.Child(NS, "ServiceStatus").Content(),
	}
	var err error
	if svc.StatusSince, err = date(si.Child(NS, "StatusStartingTime").Content()); err != nil {
		return svc, fmt.Errorf("service %q StatusStartingTime: %v", svc.Name, err)
	}
	// A service's certificates are kept as listed even where crypto/x509 cannot read them
	// (some old CA certificates encode their RSA modulus as a negative number): the list is
	// still valid, and the certificate is still the one it names.
	if svc.Certs, err = certDER(si.ChildrenNamed(NS, "ServiceDigitalIdentity")); err != nil {
		return svc, fmt.Errorf("service %q: %v", svc.Name, err)
	}
	for _, der := range svc.Certs {
		if _, err := x509.ParseCertificate(der); err != nil {
			svc.Unparsed = append(svc.Unparsed, err.Error())
		}
	}
	for _, ext := range si.Path(NS, "ServiceInformationExtensions").ChildrenNamed(NS, "Extension") {
		if a := ext.Path(NS, "AdditionalServiceInformation", "URI"); a != nil {
			svc.AdditionalSvc = append(svc.AdditionalSvc, a.Content())
		}
	}
	for _, h := range s.Path(NS, "ServiceHistory").ChildrenNamed(NS, "ServiceHistoryInstance") {
		since, err := date(h.Child(NS, "StatusStartingTime").Content())
		if err != nil {
			return svc, fmt.Errorf("service %q history: %v", svc.Name, err)
		}
		svc.History = append(svc.History, Status{h.Child(NS, "ServiceStatus").Content(), since})
	}
	return svc, nil
}

// StatusAt is the service's status at t: the current one if it started by then, else the
// history entry in force at t. ok is false if t is before the service's first status.
func (s Service) StatusAt(t time.Time) (string, bool) {
	if !t.Before(s.StatusSince) {
		return s.Status, true
	}
	best, found := Status{}, false
	for _, h := range s.History {
		if !t.Before(h.Since) && (!found || h.Since.After(best.Since)) {
			best, found = h, true
		}
	}
	return best.Status, found
}

// Signed reports whether the list was signed by one of these certificates.
func (l *List) SignedBy(certs []*x509.Certificate) bool {
	for _, c := range certs {
		if c.Equal(l.Signature.Signer) {
			return true
		}
	}
	return false
}

// EUPointer is the LOTL's pointer to itself: its location and the LOTL-signing certificates.
func (l *List) EUPointer() (Pointer, bool) {
	for _, p := range l.Pointers {
		if p.Territory == "EU" && p.MimeType == MimeXML {
			return p, true
		}
	}
	return Pointer{}, false
}

// PivotURIs are the SchemeInformationURIs that are pivot LOTLs, oldest first.
func (l *List) PivotURIs() []string {
	var out []string
	for i := len(l.InfoURIs) - 1; i >= 0; i-- {
		if u := l.InfoURIs[i]; strings.HasSuffix(u, ".xml") {
			out = append(out, u)
		}
	}
	return out
}
