package c14n

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

// TestGenerated compares canonicalization with Java's on documents written to exercise its
// hard cases (scripts/gen_c14n_docs.py, canonicalized by scripts/JavaC14N.java): the whole
// document and the Id="target" subtree, exclusive and inclusive. TLCHECK_GEN holds the
// documents, TLCHECK_GEN_JAVA what Java's canonicalizer made of them.
func TestGenerated(t *testing.T) {
	gen, java := os.Getenv("TLCHECK_GEN"), os.Getenv("TLCHECK_GEN_JAVA")
	if gen == "" || java == "" {
		// The first 60 documents, with Java's output, are kept in testdata; CI makes 400.
		gen, java = "../../testdata/c14n", "../../testdata/c14n"
	}
	files, _ := filepath.Glob(filepath.Join(gen, "*.xml"))
	compared, failed, santuario := 0, 0, 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := xmltree.Parse(data)
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		target, err := doc.ByID("target")
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		for _, c := range []struct {
			name string
			node *xmltree.Node
			opt  Options
		}{
			{"exc-doc", doc, Options{Exclusive: true}},
			{"inc-doc", doc, Options{}},
			{"exc-sub", target, Options{Exclusive: true}},
			{"inc-sub", target, Options{}},
		} {
			want, err := os.ReadFile(filepath.Join(java, filepath.Base(f)+"."+c.name))
			if err != nil {
				t.Fatal(err)
			}
			got := Canonicalize(c.node, c.opt)
			compared++
			if !bytes.Equal(got, want) && c.name == "inc-sub" && santuarioXMLAttrs(target, got, want) {
				// Canonical XML 1.0 Section 2.4 takes an inherited xml: attribute from the
				// nearest ancestor that has it; the JDK's Santuario takes the farthest. With
				// that one value swapped, the outputs must be the same.
				santuario++
				continue
			}
			if !bytes.Equal(got, want) {
				failed++
				if failed <= 5 {
					at := 0
					for at < len(got) && at < len(want) && got[at] == want[at] {
						at++
					}
					lo := max(0, at-60)
					t.Errorf("%s %s: differs at byte %d\n got %q\nwant %q", filepath.Base(f), c.name, at, got[lo:min(len(got), at+60)], want[lo:min(len(want), at+60)])
				}
			}
		}
	}
	if compared == 0 {
		t.Fatal("no documents")
	}
	t.Logf("%d compared, %d differ, %d differ only in Santuario's inherited xml: attribute", compared, failed, santuario)
	if failed > 0 {
		t.Errorf("%d of %d differ", failed, compared)
	}
}

// santuarioXMLAttrs reports whether got becomes want when each xml: attribute the subtree's top
// element inherits takes the farthest ancestor's value in place of the nearest one.
func santuarioXMLAttrs(top *xmltree.Node, got, want []byte) bool {
	fixed := got
	for _, name := range []string{"lang", "space"} {
		own := false
		for _, a := range top.Attrs {
			own = own || (a.URI == xmltree.XMLNamespace && a.Local == name)
		}
		if own {
			continue
		}
		var nearest, farthest string
		found := false
		for x := top.Parent; x != nil; x = x.Parent {
			for _, a := range x.Attrs {
				if a.URI == xmltree.XMLNamespace && a.Local == name {
					if !found {
						nearest, found = a.Value, true
					}
					farthest = a.Value
				}
			}
		}
		if found && nearest != farthest {
			end := bytes.IndexByte(fixed, '>')
			tag := bytes.Replace(fixed[:end], []byte(` xml:`+name+`="`+nearest+`"`), []byte(` xml:`+name+`="`+farthest+`"`), 1)
			fixed = append(append([]byte(nil), tag...), fixed[end:]...)
		}
	}
	return !bytes.Equal(fixed, got) && bytes.Equal(fixed, want)
}
