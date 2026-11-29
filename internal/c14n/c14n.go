// Package c14n writes XML in Canonical XML 1.0 (W3C REC, 15 March 2001) and Exclusive XML
// Canonicalization 1.0 (W3C REC, 18 July 2002), for a subtree of a document, as XML
// Signature uses them: the node-set is the subtree minus, optionally, comments and one
// excluded subtree (the enveloped Signature).
package c14n

import (
	"sort"
	"strings"

	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

// Algorithm URIs.
const (
	Inclusive             = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	InclusiveWithComments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
	Exclusive             = "http://www.w3.org/2001/10/xml-exc-c14n#"
	ExclusiveWithComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
)

type Options struct {
	Exclusive bool
	Comments  bool
	// InclusivePrefixes are prefixes Exclusive canonicalization treats as Canonical XML
	// does (the InclusiveNamespaces PrefixList); "#default" is the default namespace.
	InclusivePrefixes []string
	// Exclude is a subtree left out: the Signature element, for the enveloped-signature
	// transform.
	Exclude *xmltree.Node
}

// Canonicalize writes n (a document or an element) and everything beneath it.
func Canonicalize(n *xmltree.Node, opt Options) []byte {
	w := &writer{opt: opt}
	if n.Kind == xmltree.Document {
		seenRoot := false
		for _, c := range n.Children {
			switch c.Kind {
			case xmltree.Element:
				w.element(c, map[string]string{"": ""}, true)
				seenRoot = true
			case xmltree.Comment, xmltree.PI:
				if c.Kind == xmltree.Comment && !opt.Comments {
					continue
				}
				// Before the document element, each is followed by a line feed; after it,
				// preceded by one (Canonical XML Section 2.3).
				if seenRoot {
					w.b.WriteByte('\n')
				}
				w.node(c, nil)
				if !seenRoot {
					w.b.WriteByte('\n')
				}
			}
		}
		return []byte(w.b.String())
	}
	w.element(n, map[string]string{"": ""}, true)
	return []byte(w.b.String())
}

type writer struct {
	opt Options
	b   strings.Builder
}

func (w *writer) node(n *xmltree.Node, rendered map[string]string) {
	switch n.Kind {
	case xmltree.Element:
		w.element(n, rendered, false)
	case xmltree.Text:
		w.b.WriteString(escapeText(n.Text))
	case xmltree.Comment:
		if w.opt.Comments {
			w.b.WriteString("<!--" + n.Text + "-->")
		}
	case xmltree.PI:
		w.b.WriteString("<?" + n.Target)
		if n.Text != "" {
			w.b.WriteString(" " + n.Text)
		}
		w.b.WriteString("?>")
	}
}

// inScope is every namespace binding in scope at e, the nearest declaration winning.
func inScope(e *xmltree.Node) map[string]string {
	out := map[string]string{}
	for x := e; x != nil; x = x.Parent {
		for i := len(x.NS) - 1; i >= 0; i-- {
			if _, ok := out[x.NS[i].Prefix]; !ok {
				out[x.NS[i].Prefix] = x.NS[i].URI
			}
		}
	}
	if _, ok := out[""]; !ok {
		out[""] = ""
	}
	return out
}

// element writes e. rendered holds the namespace bindings the nearest output ancestor has
// in effect in the output; apex is true for the subtree's top element.
func (w *writer) element(e *xmltree.Node, rendered map[string]string, apex bool) {
	if e == w.opt.Exclude {
		return
	}
	scope := inScope(e)
	var prefixes []string
	if w.opt.Exclusive {
		// Exclusive: a binding is output where it is visibly utilized (the element's own
		// prefix, or an attribute's), or listed as inclusive, and not already in effect.
		used := map[string]bool{e.Prefix: true}
		for _, a := range e.Attrs {
			if a.Prefix != "" {
				used[a.Prefix] = true
			}
		}
		for _, p := range w.opt.InclusivePrefixes {
			if p == "#default" {
				p = ""
			}
			if _, ok := scope[p]; ok {
				used[p] = true
			}
		}
		for p := range used {
			if p == "xml" {
				continue
			}
			if uri, ok := rendered[p]; !ok || uri != scope[p] {
				prefixes = append(prefixes, p)
			}
		}
	} else {
		// Canonical XML: every binding in scope, where it differs from the output parent's.
		for p, uri := range scope {
			if p == "xml" {
				continue
			}
			if got, ok := rendered[p]; !ok || got != uri {
				if p == "" && uri == "" && (!ok || got == "") {
					continue
				}
				prefixes = append(prefixes, p)
			}
		}
	}
	// A default namespace of "" is written (xmlns="") only to undo a non-empty one.
	keep := prefixes[:0]
	for _, p := range prefixes {
		if p == "" && scope[""] == "" && rendered[""] == "" {
			continue
		}
		keep = append(keep, p)
	}
	prefixes = keep
	sort.Strings(prefixes)

	next := make(map[string]string, len(rendered)+len(prefixes))
	for k, v := range rendered {
		next[k] = v
	}
	qname := e.Local
	if e.Prefix != "" {
		qname = e.Prefix + ":" + e.Local
	}
	w.b.WriteString("<" + qname)
	for _, p := range prefixes {
		next[p] = scope[p]
		if p == "" {
			w.b.WriteString(` xmlns="` + escapeAttr(scope[p]) + `"`)
		} else {
			w.b.WriteString(" xmlns:" + p + `="` + escapeAttr(scope[p]) + `"`)
		}
	}
	attrs := append([]xmltree.Attr(nil), e.Attrs...)
	if apex && !w.opt.Exclusive {
		// Canonical XML carries xml: attributes (xml:lang, xml:space, ...) of ancestors
		// outside the subtree onto its top element.
		have := map[string]bool{}
		for _, a := range attrs {
			if a.URI == xmltree.XMLNamespace {
				have[a.Local] = true
			}
		}
		for x := e.Parent; x != nil; x = x.Parent {
			for _, a := range x.Attrs {
				if a.URI == xmltree.XMLNamespace && !have[a.Local] {
					attrs = append(attrs, a)
					have[a.Local] = true
				}
			}
		}
	}
	sort.SliceStable(attrs, func(i, j int) bool {
		if attrs[i].URI != attrs[j].URI {
			return attrs[i].URI < attrs[j].URI
		}
		return attrs[i].Local < attrs[j].Local
	})
	for _, a := range attrs {
		name := a.Local
		if a.Prefix != "" {
			name = a.Prefix + ":" + a.Local
		}
		w.b.WriteString(" " + name + `="` + escapeAttr(a.Value) + `"`)
	}
	w.b.WriteString(">")
	for _, c := range e.Children {
		w.node(c, next)
	}
	w.b.WriteString("</" + qname + ">")
}

func escapeText(s string) string {
	if !strings.ContainsAny(s, "&<>\r") {
		return s
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	return r.Replace(s)
}

func escapeAttr(s string) string {
	if !strings.ContainsAny(s, "&<\"\t\n\r") {
		return s
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
	return r.Replace(s)
}
