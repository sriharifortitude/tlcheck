# 1. Its own XML parser and canonicalizer

## Context

A trusted list's signature covers the list's canonical form (Exclusive XML Canonicalization
1.0). Canonicalization works on the XPath data model of the parsed document, so it depends
on exactly what the parser makes of the bytes. Get one character wrong and the digest no
longer matches.

Go's `encoding/xml` was not enough:

- It does not normalize attribute values. XML 1.0 Section 3.3.3 turns a literal tab or line
  feed in an attribute value into a space, and keeps one written as `&#x9;` or `&#xA;`.
  `encoding/xml` keeps the literal character. Once it has resolved references, the two
  can't be told apart, and they canonicalize differently (`" "` and `"&#x9;"`).
- Its Unmarshal API resolves namespace prefixes away. Exclusive canonicalization needs
  them as written: which prefixes an element uses, and where each was declared.
- It does not refuse a document type declaration outright. A trusted list never has one,
  and a verifier has no reason to accept one.

## Decision

`internal/xmltree` parses XML 1.0 itself:
- normalization: line ends first (Section 2.11), then attribute values (Section 3.3.3);
- what it keeps: prefixes and namespace declarations as written, and comments and PIs as
  nodes;
- what it checks: the Char production, and that names are XML names.

It refuses:
- DTDs, and encodings other than UTF-8;
- undefined entities, and duplicate attributes, including the same name under two prefixes;
- undeclared prefixes, and more than 256 levels of nesting.

`internal/c14n` writes Canonical XML 1.0 and Exclusive XML Canonicalization 1.0 over that
tree. It covers a whole document or a subtree, without comments, and can leave out one
subtree (the enveloped Signature).

## How this is checked

- The JDK's XML Signature implementation (Apache Santuario) verifies the same 31 trusted
  lists, and tlcheck's canonical form of all 62 of their references is the bytes Java
  digested.
- On 400 generated documents, the four canonical forms agree byte for byte, apart from one
  difference where tlcheck follows the specification and Santuario does not (ADR 3).

## Consequences

The parser is a few hundred lines that have to be right, and they are fuzzed in CI. It reads
only what trusted lists are, and refuses the rest with a reason.
