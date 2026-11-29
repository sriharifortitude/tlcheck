"""Write XML documents built to exercise canonicalization's hard cases.

    python3 scripts/gen_c14n_docs.py OUT_DIR [COUNT]

Each document mixes, at random, what Canonical XML and Exclusive XML Canonicalization treat
differently: default namespaces declared, changed and undeclared (xmlns=""); prefixes bound,
rebound to another namespace deeper down, and declared but never used; attributes in
namespaces declared on ancestors; xml:lang and xml:space at several levels; attribute values
and text with every character canonicalization escapes; comments and processing instructions
inside and outside the document element; CDATA sections; and text beyond ASCII. One element
deep in each document has Id="target", for a reference to a subtree.
"""

import random
import sys
from pathlib import Path

URIS = ["urn:a", "urn:b", "http://example.com/c", "urn:d#x"]
PREFIXES = ["a", "b", "p", "q"]
TEXTS = ["plain", "a & b", "x < y > z", "tab\there", "line\nbreak", "cr\r", "quote \" and ' apos",
         "\u00e9t\u00e9 \u4e2d\u6587 \U0001f600", "  spaces  ", "]]", ""]


def esc_text(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def esc_attr(s: str, rng: random.Random) -> str:
    out = s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
    # Tabs and line feeds either as references (kept by attribute normalization) or literal
    # (turned into spaces by it).
    for c, ref in (("\t", "&#x9;"), ("\n", "&#xA;"), ("\r", "&#xD;")):
        out = out.replace(c, ref if rng.random() < 0.5 or c == "\r" else c)
    return out


def element(rng: random.Random, depth: int, scope: dict, want_target: list) -> str:
    decls = []
    local_scope = dict(scope)
    for _ in range(rng.choice([0, 0, 1, 2])):
        p = rng.choice(PREFIXES + [""])
        u = rng.choice(URIS + ([""] if p == "" else []))
        if any(d[0] == p for d in decls):
            continue
        decls.append((p, u))
        local_scope[p] = u
    bound = [p for p, u in local_scope.items() if p and u]
    prefix = rng.choice(bound) if bound and rng.random() < 0.5 else ""
    name = (prefix + ":" if prefix else "") + rng.choice(["e", "item", "x\u00e9", "n"])
    attrs = [f'{"xmlns" if not p else "xmlns:" + p}="{u}"' for p, u in decls]
    used = set()
    for _ in range(rng.choice([0, 1, 2, 3])):
        ap = rng.choice(bound) if bound and rng.random() < 0.4 else ""
        an = rng.choice(["id", "k", "z", "a", "lang"])
        key = (local_scope.get(ap, ""), an)
        if key in used:
            continue
        used.add(key)
        attrs.append(f'{ap + ":" if ap else ""}{an}="{esc_attr(rng.choice(TEXTS), rng)}"')
    if rng.random() < 0.2:
        attrs.append(f'xml:lang="{rng.choice(["en", "de", ""])}"')
    if rng.random() < 0.1:
        attrs.append('xml:space="preserve"')
    if want_target and depth >= 2 and rng.random() < 0.5:
        attrs.append('Id="target"')
        want_target.clear()
    children = []
    if depth < 4:
        for _ in range(rng.randint(0, 3)):
            r = rng.random()
            if r < 0.5:
                children.append(element(rng, depth + 1, local_scope, want_target))
            elif r < 0.7:
                children.append(esc_text(rng.choice(TEXTS)))
            elif r < 0.8:
                children.append("<!-- c " + rng.choice(["x", "\u00e9", "a-b"]) + " -->")
            elif r < 0.9:
                children.append("<?pi " + rng.choice(["", "data", "a b"]) + "?>")
            else:
                children.append("<![CDATA[" + rng.choice(["<b>&amp;", "plain", "x > y"]) + "]]>")
    open_tag = "<" + name + "".join(" " + a for a in attrs)
    if not children and rng.random() < 0.5:
        return open_tag + "/>"
    return open_tag + ">" + "".join(children) + "</" + name + ">"


def document(rng: random.Random) -> str:
    want = [True]
    body = element(rng, 0, {"": ""}, want)
    while want:
        body = element(rng, 0, {"": ""}, want)
    head = '<?xml version="1.0" encoding="UTF-8"?>\n' if rng.random() < 0.5 else ""
    before = "<!-- before -->\n<?pi before?>\n" if rng.random() < 0.3 else ""
    after = "\n<!-- after -->" if rng.random() < 0.3 else ""
    # The document element gets a namespace context the subtree may inherit.
    return head + before + body + after + "\n"


def main() -> None:
    out = Path(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    out.mkdir(parents=True, exist_ok=True)
    for i in range(n):
        rng = random.Random(i)
        (out / f"doc-{i:04d}.xml").write_text(document(rng), encoding="utf-8", newline="\n")
    print(f"{n} documents in {out}")


if __name__ == "__main__":
    main()
