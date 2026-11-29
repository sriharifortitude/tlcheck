package tsl

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Freshness checks that a list was issued by now and is not past its next update (TS 119 612
// Section 5.3.15: a list past its NextUpdate is not to be relied on).
func (l *List) Freshness(now time.Time) error {
	if l.Issued.After(now) {
		return fmt.Errorf("the list was issued on %s, after now", l.Issued.Format(time.RFC3339))
	}
	if l.NextUpdate.IsZero() {
		return errors.New("the list is closed: it has no next update")
	}
	if now.After(l.NextUpdate) {
		return fmt.Errorf("the list was due to be replaced on %s; this one is out of date", l.NextUpdate.Format(time.RFC3339))
	}
	return nil
}

// Step is one link of the chain of trust to the LOTL.
type Step struct {
	List   string // "pivot 378", or "the LOTL"
	Signer *x509.Certificate
}

// AnchorLOTL establishes that the LOTL was signed with a LOTL-signing certificate, starting
// from the certificates the Official Journal published (oj). If the LOTL was not signed with
// one of them directly, the pivot LOTLs it lists are followed, oldest first: each must be
// signed with a certificate already trusted, and then makes its own LOTL-signing
// certificates the trusted ones (the pivot mechanism of Implementing Decision (EU) 2015/1505,
// as the Commission explains it). pivots maps each pivot's URL to its parsed list.
func AnchorLOTL(lotl *List, oj []*x509.Certificate, pivots map[string]*List) ([]Step, error) {
	if lotl.Type != TypeLOTL {
		return nil, fmt.Errorf("the list's type is %s, not the EU list of trusted lists", lotl.Type)
	}
	if len(oj) == 0 {
		return nil, errors.New("no Official Journal certificates to start from")
	}
	if lotl.SignedBy(oj) {
		return []Step{{"the LOTL", lotl.Signature.Signer}}, nil
	}
	uris := lotl.PivotURIs()
	// The chain may start at any pivot: the certificates given may be those of an older or a
	// newer Official Journal publication.
	// The error reported is the one met starting from the oldest pivot, the chain the LOTL
	// itself describes.
	var firstErr error
	for start := range uris {
		var lastErr error
		trusted := oj
		var steps []Step
		ok := true
		for _, u := range uris[start:] {
			p := pivots[u]
			if p == nil {
				ok, lastErr = false, fmt.Errorf("the pivot LOTL %s is needed and was not given", u)
				break
			}
			if !p.SignedBy(trusted) {
				ok, lastErr = false, fmt.Errorf("the pivot LOTL %s is not signed with a certificate trusted at that point", u)
				break
			}
			ptr, has := p.EUPointer()
			if !has || len(ptr.Certs) == 0 {
				ok, lastErr = false, fmt.Errorf("the pivot LOTL %s names no LOTL-signing certificates", u)
				break
			}
			steps = append(steps, Step{pivotName(u), p.Signature.Signer})
			trusted = ptr.Certs
		}
		if ok {
			if lotl.SignedBy(trusted) {
				return append(steps, Step{"the LOTL", lotl.Signature.Signer}), nil
			}
			lastErr = errors.New("the LOTL is not signed with a certificate the last pivot LOTL names")
		}
		if firstErr == nil {
			firstErr = lastErr
		}
	}
	if firstErr == nil {
		firstErr = errors.New("the LOTL is not signed with any of the Official Journal's certificates, and lists no pivot LOTLs")
	}
	return nil, firstErr
}

func pivotName(u string) string {
	i := strings.LastIndex(u, "eu-lotl-pivot-")
	if i < 0 {
		return u
	}
	return "pivot " + strings.TrimSuffix(u[i+len("eu-lotl-pivot-"):], ".xml")
}

// CheckMemberList establishes that a Member State's list is the one the LOTL points to for its
// territory, signed with a certificate the LOTL gives for it.
func CheckMemberList(l, lotl *List) (Pointer, error) {
	if l.Type != TypeEUList {
		return Pointer{}, fmt.Errorf("the list's type is %s, not an EU Member State's trusted list", l.Type)
	}
	var candidates []Pointer
	for _, p := range lotl.Pointers {
		if p.Territory == l.Territory && p.MimeType == MimeXML {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return Pointer{}, fmt.Errorf("the LOTL has no pointer to a trusted list for %q", l.Territory)
	}
	for _, p := range candidates {
		if l.SignedBy(p.Certs) {
			return p, nil
		}
	}
	return Pointer{}, fmt.Errorf("the list for %s is signed by %s, which is not among the %d certificates the LOTL gives for it",
		l.Territory, l.Signature.Signer.Subject, len(candidates[0].Certs))
}
