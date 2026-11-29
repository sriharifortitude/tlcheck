package xmltree

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	doc, err := Parse([]byte("\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<!-- c --><r xmlns=\"urn:d\" xmlns:p=\"urn:p\" a=\"1\r\n2\t3\" b=\"&#xD;&#xA;&#x9;&lt;&amp;\" p:c=\"x\">t\r\nu&#xD;<![CDATA[<x>]]><p:e/><?pi  data ?></r>"))
	if err != nil {
		t.Fatal(err)
	}
	r := doc.Root()
	if r.URI != "urn:d" || r.Local != "r" || len(doc.Children) != 2 {
		t.Fatalf("%+v", r)
	}
	// XML 1.0 Section 3.3.3: literal white space in an attribute value becomes a space;
	// character references are kept.
	if a, _ := r.Attr("a"); a != "1 2 3" {
		t.Errorf("a = %q", a)
	}
	if b, _ := r.Attr("b"); b != "\r\n\t<&" {
		t.Errorf("b = %q", b)
	}
	if r.Attrs[2].URI != "urn:p" || r.Attrs[2].Local != "c" {
		t.Errorf("p:c: %+v", r.Attrs[2])
	}
	// Line ends normalized; a character reference to CR kept; CDATA as text.
	if r.Children[0].Text != "t\nu\r<x>" {
		t.Errorf("text %q", r.Children[0].Text)
	}
	if e := r.Children[1]; e.URI != "urn:p" || e.Prefix != "p" {
		t.Errorf("p:e: %+v", e)
	}
	if pi := r.Children[2]; pi.Kind != PI || pi.Target != "pi" || pi.Text != "data " {
		t.Errorf("pi: %+v", pi)
	}
}

func TestLoneCR(t *testing.T) {
	doc, err := Parse([]byte("<r a=\"x\ry\">a\rb</r>"))
	if err != nil {
		t.Fatal(err)
	}
	if r := doc.Root(); r.Children[0].Text != "a\nb" || r.Attrs[0].Value != "x y" {
		t.Errorf("%q %q", r.Children[0].Text, r.Attrs[0].Value)
	}
}

func TestRefused(t *testing.T) {
	for in, want := range map[string]string{
		`<!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>`:        "document type",
		`<?xml version="1.0" encoding="ISO-8859-1"?><r/>`: "only UTF-8",
		"<r>\xff</r>":      "not UTF-8",
		`<r>&x;</r>`:       "not defined",
		`<r>&#0;</r>`:      "not a character",
		`<r>&#xD800;</r>`:  "not a character",
		"<r>\x01</r>":      "not allowed",
		`<r a="1" a="2"/>`: "twice",
		`<r xmlns:p="u" xmlns:q="u" p:a="1" q:a="2"/>`: "twice",
		`<p:r/>`:                          "not declared",
		`<r p:a="1"/>`:                    "not declared",
		`<r xmlns:p=""/>`:                 "empty namespace",
		`<r xmlns:xml="urn:x"/>`:          "bound",
		`<r><s></r>`:                      "closes",
		`<r>`:                             "not closed",
		`<r/><s/>`:                        "second document element",
		`text<r/>`:                        "outside",
		``:                                "no document element",
		`<r a=1/>`:                        "not quoted",
		`<r a="<"/>`:                      `"<"`,
		`<r>]]></r>`:                      `"]]>"`,
		`<r><!-- a -- b --></r>`:          `"--"`,
		`<r><?xml version="1.0"?></r>`:    "not at the start",
		`<r><!ELEMENT r ANY></r>`:         "declaration",
		`<r a="1"b="2"/>`:                 "white space",
		`<a:b:c xmlns:a="u"/>`:            "qualified name",
		strings.Repeat("<r>", MaxDepth+1): "nested",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v, want %q", in, err, want)
		}
	}
}

func TestNamespaces(t *testing.T) {
	doc, err := Parse([]byte(`<r xmlns="urn:a" xmlns:p="urn:p"><s xmlns="" xmlns:p="urn:q"><p:t/><u/></s></r>`))
	if err != nil {
		t.Fatal(err)
	}
	s := doc.Root().Children[0]
	if s.URI != "" || s.Children[0].URI != "urn:q" || s.Children[1].URI != "" {
		t.Errorf("%q %q %q", s.URI, s.Children[0].URI, s.Children[1].URI)
	}
	if u, _ := s.LookupNS("xml"); u != XMLNamespace {
		t.Error("xml prefix")
	}
}

func TestByID(t *testing.T) {
	doc, _ := Parse([]byte(`<r><a Id="x"/><b ID="y"/><c id="z"/><d Id="w"/><e Id="w"/></r>`))
	for _, id := range []string{"x", "y", "z"} {
		if n, err := doc.ByID(id); err != nil || n == nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	if _, err := doc.ByID("w"); err == nil || !strings.Contains(err.Error(), "2 elements") {
		t.Errorf("duplicate Id: %v", err)
	}
	if _, err := doc.ByID("none"); err == nil {
		t.Error("missing Id")
	}
}

func TestNilSafe(t *testing.T) {
	var n *Node
	if n.Child("u", "x") != nil || n.ChildrenNamed("u", "x") != nil || n.Path("u", "a", "b") != nil || n.Content() != "" {
		t.Error("nil lookups")
	}
	if _, ok := n.Attr("a"); ok {
		t.Error("nil Attr")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{`<r a="1">t</r>`, `<p:r xmlns:p="u"><!--c--><?pi d?></p:r>`, `<r>&#x10FFFF;&amp;<![CDATA[x]]></r>`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data)
		if err != nil {
			return
		}
		if doc.Root() == nil {
			t.Fatal("parsed without a document element")
		}
	})
}
