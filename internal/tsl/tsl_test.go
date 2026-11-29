package tsl

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const eu = "../../testdata/eu/"

func load(t *testing.T, f string) *List {
	t.Helper()
	data, err := os.ReadFile(eu + f)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", f, err)
	}
	return l
}

func pivots(t *testing.T, lotl *List, skip string) map[string]*List {
	out := map[string]*List{}
	for _, u := range lotl.PivotURIs() {
		if strings.Contains(u, skip) && skip != "" {
			continue
		}
		out[u] = load(t, filepath.Base(u))
	}
	return out
}

// pivot282Signer is the certificate that signed pivot LOTL 282, the oldest the LOTL lists.
// It stands for the Official Journal's certificates, which tlcheck cannot fetch here (ADR 2).
func pivot282Signer(t *testing.T) []*x509.Certificate {
	data, _ := os.ReadFile(eu + "pivot-282-signer.pem")
	b, _ := pem.Decode(data)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return []*x509.Certificate{c}
}

func TestLOTL(t *testing.T) {
	lotl := load(t, "eu-lotl.xml")
	if lotl.Type != TypeLOTL || lotl.Sequence != "398" || lotl.Territory != "EU" {
		t.Errorf("%s %s %s", lotl.Type, lotl.Sequence, lotl.Territory)
	}
	n := 0
	for _, p := range lotl.Pointers {
		if p.MimeType == MimeXML && p.Territory != "EU" {
			n++
		}
	}
	if n != 31 {
		t.Errorf("%d pointers to XML lists", n)
	}
	if got := strings.Join(lotl.PivotURIs(), " "); !strings.HasPrefix(got, "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-282.xml") || !strings.HasSuffix(got, "eu-lotl-pivot-378.xml") {
		t.Errorf("pivots oldest first: %s", got)
	}
}

func TestPivotChain(t *testing.T) {
	lotl := load(t, "eu-lotl.xml")
	steps, err := AnchorLOTL(lotl, pivot282Signer(t), pivots(t, lotl, ""))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range steps {
		names = append(names, s.List)
	}
	if got := strings.Join(names, ", "); got != "pivot 282, pivot 300, pivot 335, pivot 341, pivot 378, the LOTL" {
		t.Errorf("chain: %s", got)
	}
	// From the current signer directly, as from an Official Journal publication naming it.
	steps, err = AnchorLOTL(lotl, []*x509.Certificate{lotl.Signature.Signer}, nil)
	if err != nil || len(steps) != 1 {
		t.Errorf("direct: %v %v", steps, err)
	}
	// A pivot missing breaks the chain.
	if _, err := AnchorLOTL(lotl, pivot282Signer(t), pivots(t, lotl, "pivot-335")); err == nil || !strings.Contains(err.Error(), "pivot-335") {
		t.Errorf("without pivot 335: %v", err)
	}
	// Certificates that signed none of it.
	uk := load(t, "Final_EU_TSL-UKsigned.xml")
	other := []*x509.Certificate{}
	for _, p := range uk.Pointers {
		other = append(other, p.Certs...)
	}
	ptr, _ := lotl.EUPointer()
	for _, c := range ptr.Certs {
		for i, o := range other {
			if o.Equal(c) {
				other = append(other[:i], other[i+1:]...)
				break
			}
		}
	}
	if _, err := AnchorLOTL(lotl, other[:1], pivots(t, lotl, "")); err == nil {
		t.Error("anchored in an unrelated certificate")
	}
	if _, err := AnchorLOTL(uk, pivot282Signer(t), nil); err == nil || !strings.Contains(err.Error(), "not the EU list of trusted lists") {
		t.Errorf("the UK list as a LOTL: %v", err)
	}
}

func TestMemberList(t *testing.T) {
	lotl := load(t, "eu-lotl.xml")
	uk := load(t, "Final_EU_TSL-UKsigned.xml")
	if _, err := CheckMemberList(uk, lotl); err != nil {
		t.Errorf("UK: %v", err)
	}
	// The UK's list is closed (the UK left the EU): no next update, so not to be relied on now.
	if err := uk.Freshness(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("UK freshness: %v", err)
	}
	// A list claiming another territory has no pointer whose certificates signed it.
	uk.Territory = "FR"
	if _, err := CheckMemberList(uk, lotl); err == nil || !strings.Contains(err.Error(), "not among") {
		t.Errorf("UK as FR: %v", err)
	}
	uk.Territory = "XX"
	if _, err := CheckMemberList(uk, lotl); err == nil || !strings.Contains(err.Error(), "no pointer") {
		t.Errorf("UK as XX: %v", err)
	}
	if _, err := CheckMemberList(lotl, lotl); err == nil || !strings.Contains(err.Error(), "not an EU Member State's") {
		t.Errorf("LOTL as a member list: %v", err)
	}
}

func TestFreshness(t *testing.T) {
	lotl := load(t, "eu-lotl.xml")
	for at, want := range map[string]string{
		"2026-11-29T00:00:00Z": "",
		"2026-11-01T00:00:00Z": "after now",
		"2027-05-03T00:00:00Z": "out of date",
	} {
		now, _ := time.Parse(time.RFC3339, at)
		err := lotl.Freshness(now)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", at, err, want)
		}
	}
}

func TestStatusAt(t *testing.T) {
	s := Service{Status: StatusPrefix + "withdrawn", StatusSince: day("2020-01-01"),
		History: []Status{{StatusPrefix + "granted", day("2016-07-01")}, {"http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/undersupervision", day("2010-01-01")}}}
	for at, want := range map[string]string{"2021-01-01": "withdrawn", "2018-01-01": "granted", "2012-01-01": "undersupervision", "2005-01-01": ""} {
		got, ok := s.StatusAt(day(at))
		if Short(got) != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", at, Short(got), ok, want)
		}
	}
}

// The history in either order: the entry in force is the latest one started by then.
func TestStatusAtOldestFirst(t *testing.T) {
	s := Service{Status: StatusPrefix + "withdrawn", StatusSince: day("2020-01-01"),
		History: []Status{{StatusPrefix + "undersupervision", day("2010-01-01")}, {StatusPrefix + "granted", day("2016-07-01")}}}
	if got, _ := s.StatusAt(day("2018-01-01")); Short(got) != "granted" {
		t.Errorf("2018: %s", Short(got))
	}
}

func day(s string) time.Time {
	t, _ := time.Parse("2006-01-02", s)
	return t
}

func TestShort(t *testing.T) {
	if Short(TypePrefix+"CA/QC") != "CA/QC" || Short(StatusPrefix+"granted") != "granted" || Short("urn:x") != "urn:x" {
		t.Error("Short")
	}
}
