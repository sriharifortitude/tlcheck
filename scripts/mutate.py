"""Mutation testing: each mutant bends one rule of parsing, canonicalization or verification,
and the tests must notice.

    python3 scripts/mutate.py [--only N]

Applies each mutant to the source in turn, restoring it afterwards (also on Ctrl-C), runs
`go test ./...`, and lists the mutants the tests did not kill. Strings holding Go escapes
are raw (r"..."), so that "\n" is the two characters the Go source has.
"""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NL, TAB = "\n", "\t"

MUTANTS = [
    # XML parsing.
    ("internal/xmltree/xmltree.go", 'case strings.HasPrefix(p.rest(), "<!DOCTYPE"):', 'case strings.HasPrefix(p.rest(), "<!DOCTYPEX"):'),
    ("internal/xmltree/xmltree.go", r"case attr && (c == '\t' || c == '\n' || c == '\r'):", "case false:"),
    ("internal/xmltree/xmltree.go", r'data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))', "data = data"),
    ("internal/xmltree/xmltree.go", "if a.name == name {", "if false {"),
    ("internal/xmltree/xmltree.go", "if seen[key] {", "if false {"),
    ("internal/xmltree/xmltree.go", 'return fmt.Errorf("the prefix %s of <%s> is not declared", e.Prefix, qname)', "e.URI = uri"),
    ("internal/xmltree/xmltree.go", '&& !strings.EqualFold(v, "UTF-8") {', "&& false {"),
    ("internal/xmltree/xmltree.go", 'return nil, fmt.Errorf("%d elements have the Id %q", len(found), id)', "return found[0], nil"),
    ("internal/xmltree/xmltree.go", "if depth >= MaxDepth {", "if depth >= MaxDepth*100 {"),
    ("internal/xmltree/xmltree.go", 'case "gt":' + NL + TAB * 4 + "b.WriteByte('>')", 'case "gt":' + NL + TAB * 4 + "b.WriteByte('<')"),
    # Canonicalization.
    ("internal/c14n/c14n.go", r'r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")', r'r := strings.NewReplacer("&", "&amp;", "<", "&lt;", "\r", "&#xD;")'),
    ("internal/c14n/c14n.go", r'"\t", "&#x9;", "\n", "&#xA;",', r'"\n", "&#xA;",'),
    ("internal/c14n/c14n.go", "sort.Strings(prefixes)", "_ = sort.Strings"),
    ("internal/c14n/c14n.go", "if attrs[i].URI != attrs[j].URI {", "if false {"),
    ("internal/c14n/c14n.go", "if uri, ok := rendered[p]; !ok || uri != scope[p] {", "if true {"),
    ("internal/c14n/c14n.go", 'if p == "" && scope[""] == "" && rendered[""] == "" {', 'if p == "" && scope[""] == "" {'),
    ("internal/c14n/c14n.go", "if apex && !w.opt.Exclusive {", "if false {"),
    ("internal/c14n/c14n.go", "if a.URI == xmltree.XMLNamespace && !have[a.Local] {", "if a.URI == xmltree.XMLNamespace {"),
    ("internal/c14n/c14n.go", "if w.opt.Comments {", "if true {"),
    ("internal/c14n/c14n.go", "if e == w.opt.Exclude {", "if false {"),
    ("internal/c14n/c14n.go", "if seenRoot {" + NL + TAB * 5 + r"w.b.WriteByte('\n')", "if !seenRoot {" + NL + TAB * 5 + r"w.b.WriteByte('\n')"),
    ("internal/c14n/c14n.go", 'if a.Prefix != "" {' + NL + TAB * 4 + "used[a.Prefix] = true", "if false {" + NL + TAB * 4 + "used[a.Prefix] = true"),
    # XML Signature.
    ("internal/xmldsig/xmldsig.go", "case len(sigs) > 1:", "case false:"),
    ("internal/xmldsig/xmldsig.go", "case sigs[0].Parent != root:", "case false:"),
    ("internal/xmldsig/xmldsig.go", "if !wholeDocument {", "if false {"),
    ("internal/xmldsig/xmldsig.go", "if !bytes.Equal(d.Sum(nil), want) {" + NL + TAB * 2 + "where", "if false {" + NL + TAB * 2 + "where"),
    ("internal/xmldsig/xmldsig.go", "if err := verifySignature(key, method.Kind, method.Hash, signed, value); err != nil {", "if err := verifySignature(key, method.Kind, method.Hash, signed, value); false && err != nil {"),
    ("internal/xmldsig/xmldsig.go", "if bytes.Equal(d.Sum(nil), want) {" + NL + TAB * 4 + "return cert, nil", "if true {" + NL + TAB * 4 + "return cert, nil"),
    ("internal/xmldsig/xmldsig.go", "if signedProps == nil {", "if false {"),
    ("internal/xmldsig/xmldsig.go", 'case strings.HasPrefix(uri, "#") && !strings.HasPrefix(uri, "#xpointer("):', 'case uri != "":'),
    ("internal/xmldsig/xmldsig.go", "opt.Exclude = sig", "opt.Exclude = nil"),
    ("internal/xmldsig/xmldsig.go", "err = rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})", "err = rsa.VerifyPKCS1v15(k, h, digest, sig)"),
    ("internal/xmldsig/xmldsig.go", "if !spki.Algorithm.OID.Equal(oidRSAPSS) {", "if false {"),
    # Trusted lists.
    ("internal/tsl/trust.go", "if lotl.SignedBy(oj) {", "if true {"),
    ("internal/tsl/trust.go", "if !p.SignedBy(trusted) {", "if false {"),
    ("internal/tsl/trust.go", "trusted = ptr.Certs", "_ = ptr.Certs"),
    ("internal/tsl/trust.go", "if now.After(l.NextUpdate) {", "if false {"),
    ("internal/tsl/trust.go", "if l.NextUpdate.IsZero() {", "if false {"),
    ("internal/tsl/trust.go", "if p.Territory == l.Territory && p.MimeType == MimeXML {", "if p.MimeType == MimeXML {"),
    ("internal/tsl/trust.go", "if l.SignedBy(p.Certs) {", "if true {"),
    ("internal/tsl/trust.go", "if l.Type != TypeEUList {", "if false {"),
    ("internal/tsl/tsl.go", "for i := len(l.InfoURIs) - 1; i >= 0; i-- {", "for i := 0; i < len(l.InfoURIs); i++ {"),
    ("internal/tsl/tsl.go", "if !t.Before(h.Since) && (!found || h.Since.After(best.Since)) {", "if !t.Before(h.Since) && !found {"),
    # Output.
    ("cmd/tlcheck/main.go", r"if r != '\n' && (unicode.IsControl(r) ||", "if false && (unicode.IsControl(r) ||"),
    ("cmd/tlcheck/main.go", "if len(o.statuses) > 0 && !matches(o.statuses, tsl.Short(status)) {", "if false {"),
]


def go_test() -> bool:
    return subprocess.run(["go", "test", "-count=1", "./..."], cwd=ROOT, capture_output=True).returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int)
    a = ap.parse_args()
    if not go_test():
        sys.exit("the tests fail before any mutant is applied")
    alive = []
    for n, (rel, old, new) in enumerate(MUTANTS):
        if a.only is not None and n != a.only:
            continue
        path = ROOT / rel
        src = path.read_text(encoding="utf-8")
        if src.count(old) != 1:
            sys.exit(f"mutant {n}: {old!r} is in {rel} {src.count(old)} times")
        try:
            path.write_text(src.replace(old, new), encoding="utf-8", newline="\n")
            killed = not go_test()
        finally:
            path.write_text(src, encoding="utf-8", newline="\n")
        print(f"{n:2} {'killed' if killed else 'ALIVE '} {rel}: {old.splitlines()[0][:70]}", flush=True)
        if not killed:
            alive.append(n)
    if a.only is None:
        print(f"{len(MUTANTS) - len(alive)} of {len(MUTANTS)} killed")
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
