// Package xmltree parses XML 1.0 into a tree that keeps what canonicalization needs:
// namespace prefixes and declarations as written, attribute values normalized as XML 1.0
// Section 3.3.3 says, and comments and processing instructions.
//
// It reads only what a trusted list or a signature holds. A document type declaration is
// refused (so there are no external entities and no entity expansion), and so is any
// encoding but UTF-8.
package xmltree

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Kind int

const (
	Document Kind = iota
	Element
	Text
	Comment
	PI
)

// XMLNamespace is the namespace the xml prefix is bound to.
const XMLNamespace = "http://www.w3.org/XML/1998/namespace"

// MaxDepth is how deeply elements may nest.
const MaxDepth = 256

type Node struct {
	Kind     Kind
	Parent   *Node
	Children []*Node

	// Element
	Prefix, Local, URI string
	Attrs              []Attr   // attributes other than namespace declarations
	NS                 []NSDecl // namespace declarations on this element, in document order

	// Text, Comment, PI
	Text   string // character data; a comment's or a PI's content
	Target string // PI target
}

type Attr struct {
	Prefix, Local, URI, Value string
}

type NSDecl struct {
	Prefix string // "" for the default namespace
	URI    string
}

// Parse reads a document.
func Parse(data []byte) (*Node, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) {
		return nil, errors.New("the document is not UTF-8")
	}
	// XML 1.0 Section 2.11: CR LF and a lone CR become LF before anything else.
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	p := &parser{src: string(data)}
	doc := &Node{Kind: Document}
	if err := p.document(doc); err != nil {
		line := 1 + strings.Count(p.src[:min(p.pos, len(p.src))], "\n")
		return nil, fmt.Errorf("XML line %d: %v", line, err)
	}
	return doc, nil
}

type parser struct {
	src string
	pos int
}

func (p *parser) rest() string { return p.src[p.pos:] }
func (p *parser) eat(s string) bool {
	if strings.HasPrefix(p.rest(), s) {
		p.pos += len(s)
		return true
	}
	return false
}
func (p *parser) space() bool {
	start := p.pos
	for p.pos < len(p.src) && isSpace(p.src[p.pos]) {
		p.pos++
	}
	return p.pos > start
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func (p *parser) document(doc *Node) error {
	if strings.HasPrefix(p.rest(), "<?xml") && len(p.rest()) > 5 && isSpace(p.rest()[5]) {
		if err := p.xmlDecl(); err != nil {
			return err
		}
	}
	root := false
	for {
		p.space()
		switch {
		case p.pos >= len(p.src):
			if !root {
				return errors.New("no document element")
			}
			return nil
		case strings.HasPrefix(p.rest(), "<!DOCTYPE"):
			return errors.New("a document type declaration is not accepted")
		case strings.HasPrefix(p.rest(), "<!--"):
			c, err := p.comment()
			if err != nil {
				return err
			}
			c.Parent = doc
			doc.Children = append(doc.Children, c)
		case strings.HasPrefix(p.rest(), "<?"):
			pi, err := p.pi()
			if err != nil {
				return err
			}
			pi.Parent = doc
			doc.Children = append(doc.Children, pi)
		case strings.HasPrefix(p.rest(), "<"):
			if root {
				return errors.New("a second document element")
			}
			e, err := p.element(doc, 0)
			if err != nil {
				return err
			}
			doc.Children = append(doc.Children, e)
			root = true
		default:
			return errors.New("text outside the document element")
		}
	}
}

func (p *parser) xmlDecl() error {
	end := strings.Index(p.rest(), "?>")
	if end < 0 {
		return errors.New("unterminated XML declaration")
	}
	decl := p.rest()[5:end]
	p.pos += end + 2
	for _, f := range strings.Fields(decl) {
		k, v, _ := strings.Cut(f, "=")
		v = strings.Trim(v, `"'`)
		if k == "encoding" && !strings.EqualFold(v, "UTF-8") {
			return fmt.Errorf("the document is declared %s; only UTF-8 is read", v)
		}
	}
	return nil
}

func (p *parser) comment() (*Node, error) {
	p.pos += 4
	end := strings.Index(p.rest(), "--")
	if end < 0 {
		return nil, errors.New("unterminated comment")
	}
	text := p.rest()[:end]
	p.pos += end
	if !p.eat("-->") {
		return nil, errors.New(`"--" inside a comment`)
	}
	if err := chars(text); err != nil {
		return nil, err
	}
	return &Node{Kind: Comment, Text: text}, nil
}

func (p *parser) pi() (*Node, error) {
	p.pos += 2
	target := p.name()
	if target == "" {
		return nil, errors.New("a processing instruction with no target")
	}
	if strings.EqualFold(target, "xml") {
		return nil, errors.New("an XML declaration that is not at the start")
	}
	end := strings.Index(p.rest(), "?>")
	if end < 0 {
		return nil, errors.New("unterminated processing instruction")
	}
	data := p.rest()[:end]
	p.pos += end + 2
	if data != "" && !isSpace(data[0]) {
		return nil, errors.New("a processing instruction's target runs into its data")
	}
	data = strings.TrimLeft(data, " \t\n\r")
	if err := chars(data); err != nil {
		return nil, err
	}
	return &Node{Kind: PI, Target: target, Text: data}, nil
}

func (p *parser) name() string {
	start := p.pos
	for p.pos < len(p.src) {
		r, size := utf8.DecodeRuneInString(p.src[p.pos:])
		if p.pos == start && !nameStart(r) || p.pos > start && !nameChar(r) {
			break
		}
		p.pos += size
	}
	return p.src[start:p.pos]
}

// nameStart and nameChar follow XML 1.0 (Fifth Edition) Section 2.3.
func nameStart(r rune) bool {
	return r == ':' || r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' ||
		r >= 0xC0 && r <= 0xD6 || r >= 0xD8 && r <= 0xF6 || r >= 0xF8 && r <= 0x2FF ||
		r >= 0x370 && r <= 0x37D || r >= 0x37F && r <= 0x1FFF || r >= 0x200C && r <= 0x200D ||
		r >= 0x2070 && r <= 0x218F || r >= 0x2C00 && r <= 0x2FEF || r >= 0x3001 && r <= 0xD7FF ||
		r >= 0xF900 && r <= 0xFDCF || r >= 0xFDF0 && r <= 0xFFFD || r >= 0x10000 && r <= 0xEFFFF
}

func nameChar(r rune) bool {
	return nameStart(r) || r == '-' || r == '.' || r >= '0' && r <= '9' || r == 0xB7 ||
		r >= 0x300 && r <= 0x36F || r >= 0x203F && r <= 0x2040
}

// chars checks XML 1.0's Char production.
func chars(s string) error {
	for _, r := range s {
		if !(r == 0x9 || r == 0xA || r == 0xD || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF) {
			return fmt.Errorf("the character %U is not allowed in XML", r)
		}
	}
	return nil
}

type rawAttr struct{ name, value string }

func (p *parser) element(parent *Node, depth int) (*Node, error) {
	if depth >= MaxDepth {
		return nil, fmt.Errorf("elements nested more than %d deep", MaxDepth)
	}
	p.pos++ // <
	qname := p.name()
	if qname == "" {
		return nil, errors.New("a tag with no name")
	}
	e := &Node{Kind: Element, Parent: parent}
	var raw []rawAttr
	for {
		had := p.space()
		if p.eat("/>") {
			return e, p.resolve(e, qname, raw)
		}
		if p.eat(">") {
			break
		}
		if !had {
			return nil, fmt.Errorf("expected white space, > or /> in <%s>", qname)
		}
		name := p.name()
		if name == "" {
			return nil, fmt.Errorf("an attribute with no name in <%s>", qname)
		}
		p.space()
		if !p.eat("=") {
			return nil, fmt.Errorf("attribute %s has no value", name)
		}
		p.space()
		v, err := p.attrValue()
		if err != nil {
			return nil, fmt.Errorf("attribute %s: %v", name, err)
		}
		for _, a := range raw {
			if a.name == name {
				return nil, fmt.Errorf("attribute %s twice in <%s>", name, qname)
			}
		}
		raw = append(raw, rawAttr{name, v})
	}
	if err := p.resolve(e, qname, raw); err != nil {
		return nil, err
	}
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			e.Children = append(e.Children, &Node{Kind: Text, Parent: e, Text: text.String()})
			text.Reset()
		}
	}
	for {
		lt := strings.IndexByte(p.rest(), '<')
		if lt < 0 {
			return nil, fmt.Errorf("<%s> is not closed", qname)
		}
		if lt > 0 {
			s, err := decodeText(p.rest()[:lt], false)
			if err != nil {
				return nil, err
			}
			text.WriteString(s)
			p.pos += lt
		}
		switch {
		case p.eat("</"):
			end := p.name()
			if end != qname {
				return nil, fmt.Errorf("</%s> closes <%s>", end, qname)
			}
			p.space()
			if !p.eat(">") {
				return nil, fmt.Errorf("</%s is not closed", end)
			}
			flush()
			return e, nil
		case p.eat("<![CDATA["):
			end := strings.Index(p.rest(), "]]>")
			if end < 0 {
				return nil, errors.New("unterminated CDATA section")
			}
			s := p.rest()[:end]
			if err := chars(s); err != nil {
				return nil, err
			}
			text.WriteString(s)
			p.pos += end + 3
		case strings.HasPrefix(p.rest(), "<!--"):
			flush()
			c, err := p.comment()
			if err != nil {
				return nil, err
			}
			c.Parent = e
			e.Children = append(e.Children, c)
		case strings.HasPrefix(p.rest(), "<?"):
			flush()
			pi, err := p.pi()
			if err != nil {
				return nil, err
			}
			pi.Parent = e
			e.Children = append(e.Children, pi)
		case strings.HasPrefix(p.rest(), "<!"):
			return nil, errors.New("a declaration inside an element")
		default:
			flush()
			child, err := p.element(e, depth+1)
			if err != nil {
				return nil, err
			}
			e.Children = append(e.Children, child)
		}
	}
}

// attrValue reads a quoted value and normalizes it (XML 1.0 Section 3.3.3, for CDATA
// attributes): each literal white space character becomes a space; character references
// are kept as the characters they stand for.
func (p *parser) attrValue() (string, error) {
	if p.pos >= len(p.src) || (p.src[p.pos] != '"' && p.src[p.pos] != '\'') {
		return "", errors.New("the value is not quoted")
	}
	q := p.src[p.pos]
	p.pos++
	end := strings.IndexByte(p.rest(), q)
	if end < 0 {
		return "", errors.New("the value is not closed")
	}
	raw := p.rest()[:end]
	p.pos += end + 1
	if strings.ContainsRune(raw, '<') {
		return "", errors.New(`"<" in the value`)
	}
	return decodeText(raw, true)
}

// decodeText resolves character and predefined entity references. In an attribute value,
// literal tab, line feed and carriage return become spaces before references are resolved.
func decodeText(s string, attr bool) (string, error) {
	if err := chars(s); err != nil {
		return "", err
	}
	if !attr && strings.Contains(s, "]]>") {
		return "", errors.New(`"]]>" in text`)
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case attr && (c == '\t' || c == '\n' || c == '\r'):
			b.WriteByte(' ')
			i++
		case c == '&':
			semi := strings.IndexByte(s[i:], ';')
			if semi < 0 {
				return "", errors.New(`"&" that is not a reference`)
			}
			ref := s[i+1 : i+semi]
			i += semi + 1
			switch ref {
			case "lt":
				b.WriteByte('<')
			case "gt":
				b.WriteByte('>')
			case "amp":
				b.WriteByte('&')
			case "apos":
				b.WriteByte('\'')
			case "quot":
				b.WriteByte('"')
			default:
				if !strings.HasPrefix(ref, "#") {
					return "", fmt.Errorf("the entity &%s; is not defined", ref)
				}
				var n uint64
				var err error
				if strings.HasPrefix(ref, "#x") {
					n, err = strconv.ParseUint(ref[2:], 16, 32)
				} else {
					n, err = strconv.ParseUint(ref[1:], 10, 32)
				}
				r := rune(n)
				if err != nil || chars(string(r)) != nil || !utf8.ValidRune(r) {
					return "", fmt.Errorf("&%s; is not a character XML allows", ref)
				}
				b.WriteRune(r)
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), nil
}

// resolve splits namespace declarations from attributes and binds the prefixes.
func (p *parser) resolve(e *Node, qname string, raw []rawAttr) error {
	for _, a := range raw {
		switch {
		case a.name == "xmlns":
			e.NS = append(e.NS, NSDecl{"", a.value})
		case strings.HasPrefix(a.name, "xmlns:"):
			prefix := a.name[6:]
			if a.value == "" {
				return fmt.Errorf("the prefix %s is declared with an empty namespace", prefix)
			}
			if prefix == "xmlns" || (prefix == "xml") != (a.value == XMLNamespace) {
				return fmt.Errorf("the prefix %s is bound to %s", prefix, a.value)
			}
			e.NS = append(e.NS, NSDecl{prefix, a.value})
		}
	}
	var err error
	if e.Prefix, e.Local, err = split(qname); err != nil {
		return err
	}
	uri, ok := e.LookupNS(e.Prefix)
	if !ok {
		return fmt.Errorf("the prefix %s of <%s> is not declared", e.Prefix, qname)
	}
	e.URI = uri
	seen := map[string]bool{}
	for _, a := range raw {
		if a.name == "xmlns" || strings.HasPrefix(a.name, "xmlns:") {
			continue
		}
		prefix, local, err := split(a.name)
		if err != nil {
			return err
		}
		uri := ""
		if prefix != "" {
			if uri, ok = e.LookupNS(prefix); !ok {
				return fmt.Errorf("the prefix %s of attribute %s is not declared", prefix, a.name)
			}
		}
		key := uri + " " + local
		if seen[key] {
			return fmt.Errorf("attribute %s is given twice under different prefixes", a.name)
		}
		seen[key] = true
		e.Attrs = append(e.Attrs, Attr{prefix, local, uri, a.value})
	}
	return nil
}

func split(qname string) (prefix, local string, err error) {
	prefix, local, ok := strings.Cut(qname, ":")
	if !ok {
		return "", qname, nil
	}
	if prefix == "" || local == "" || strings.Contains(local, ":") {
		return "", "", fmt.Errorf("%q is not a qualified name", qname)
	}
	return prefix, local, nil
}

// LookupNS finds the namespace a prefix is bound to at this element ("" for the default
// namespace, which is unbound by default).
func (n *Node) LookupNS(prefix string) (string, bool) {
	if prefix == "xml" {
		return XMLNamespace, true
	}
	for e := n; e != nil; e = e.Parent {
		for i := len(e.NS) - 1; i >= 0; i-- {
			if e.NS[i].Prefix == prefix {
				return e.NS[i].URI, true
			}
		}
	}
	if prefix == "" {
		return "", true
	}
	return "", false
}

// Root returns a document's element.
func (n *Node) Root() *Node {
	for _, c := range n.Children {
		if c.Kind == Element {
			return c
		}
	}
	return nil
}

// Attr returns the value of an attribute with no namespace.
func (n *Node) Attr(local string) (string, bool) {
	if n == nil {
		return "", false
	}
	for _, a := range n.Attrs {
		if a.URI == "" && a.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

// The lookups below are safe on a nil node, which is what a missing element gives: a
// document that lacks one is reported as lacking it, not as a crash.

// Child returns the first child element with this namespace and local name.
func (n *Node) Child(uri, local string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Kind == Element && c.URI == uri && c.Local == local {
			return c
		}
	}
	return nil
}

// ChildrenNamed returns the child elements with this namespace and local name.
func (n *Node) ChildrenNamed(uri, local string) []*Node {
	if n == nil {
		return nil
	}
	var out []*Node
	for _, c := range n.Children {
		if c.Kind == Element && c.URI == uri && c.Local == local {
			out = append(out, c)
		}
	}
	return out
}

// Path follows child elements of one namespace by local name.
func (n *Node) Path(uri string, locals ...string) *Node {
	for _, l := range locals {
		if n == nil {
			return nil
		}
		n = n.Child(uri, l)
	}
	return n
}

// Content is the element's text, its child text nodes joined, trimmed of white space.
func (n *Node) Content() string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range n.Children {
		if c.Kind == Text {
			b.WriteString(c.Text)
		}
	}
	return strings.TrimFunc(b.String(), unicode.IsSpace)
}

// Walk visits the node and every node beneath it, in document order.
func (n *Node) Walk(f func(*Node)) {
	f(n)
	for _, c := range n.Children {
		c.Walk(f)
	}
}

// ByID finds the element whose Id (or ID, or id) attribute has this value. XML Signature
// references XAdES properties this way; a value held by two elements is an error, since the
// reference would be ambiguous.
func (n *Node) ByID(id string) (*Node, error) {
	var found []*Node
	n.Walk(func(x *Node) {
		if x.Kind != Element {
			return
		}
		for _, name := range []string{"Id", "ID", "id"} {
			if v, ok := x.Attr(name); ok && v == id {
				found = append(found, x)
				return
			}
		}
	})
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no element has the Id %q", id)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("%d elements have the Id %q", len(found), id)
}
