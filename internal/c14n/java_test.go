package c14n

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

const dsig = "http://www.w3.org/2000/09/xmldsig#"

// TestJavaCorpus compares the canonical form of each signed reference of the trusted lists
// in TLCHECK_CORPUS with the bytes Java's XML Signature implementation digested
// (scripts/JavaTL.java writes them, as NAME.ref0 and NAME.ref1, to TLCHECK_JAVA).
func TestJavaCorpus(t *testing.T) {
	corpus, java := os.Getenv("TLCHECK_CORPUS"), os.Getenv("TLCHECK_JAVA")
	if corpus == "" || java == "" {
		t.Skip("set TLCHECK_CORPUS and TLCHECK_JAVA")
	}
	files, _ := filepath.Glob(filepath.Join(corpus, "*.xml"))
	n := 0
	for _, f := range files {
		data, _ := os.ReadFile(f)
		doc, err := xmltree.Parse(data)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		var sig *xmltree.Node
		doc.Walk(func(x *xmltree.Node) {
			if sig == nil && x.Kind == xmltree.Element && x.URI == dsig && x.Local == "Signature" {
				sig = x
			}
		})
		got0 := Canonicalize(doc, Options{Exclusive: true, Exclude: sig})
		var sp *xmltree.Node
		sig.Walk(func(x *xmltree.Node) {
			if x.Kind == xmltree.Element && x.Local == "SignedProperties" {
				sp = x
			}
		})
		got1 := Canonicalize(sp, Options{Exclusive: true})
		for i, got := range [][]byte{got0, got1} {
			want, err := os.ReadFile(filepath.Join(java, filepath.Base(f)+".ref"+string(rune('0'+i))))
			if err != nil {
				t.Fatal(err)
			}
			n++
			if !bytes.Equal(got, want) {
				at := 0
				for at < len(got) && at < len(want) && got[at] == want[at] {
					at++
				}
				lo := max(0, at-80)
				t.Errorf("%s ref%d: differs at byte %d of %d/%d\n got %q\nwant %q", filepath.Base(f), i, at, len(got), len(want),
					got[lo:min(len(got), at+80)], want[lo:min(len(want), at+80)])
			}
		}
	}
	t.Logf("%d references compared", n)
}
