# tlcheck

Verifies the EU's trusted lists. These are the signed XML documents (ETSI TS 119 612) that
say which providers may issue qualified certificates, signatures, seals and time stamps
under eIDAS. Any verifier of eIDAS trust services, eudicheck included, has to start from them.

- **The list of trusted lists (LOTL).** It is checked against the LOTL-signing certificates
  the Official Journal publishes. Where the LOTL was signed with a newer certificate,
  tlcheck follows the pivot LOTLs: each must be signed with a certificate the one before it
  announced.
- **Each Member State's list.** It must be the list the LOTL points to for its country,
  signed with a certificate the LOTL gives for it, and not past its next update.
- **Then** tlcheck lists the trust services, with each one's status at a given time, or
  writes the certificates of the services you choose as PEM.

Verifying them means XML Signature with XAdES over Exclusive XML Canonicalization. tlcheck
does that itself, with its own XML parser and canonicalizer. It needs nothing outside Go's
standard library.

## Install

```
go install github.com/sriharifortitude/tlcheck/cmd/tlcheck@latest
```

## Use

Here the LOTL is checked from the certificate that signed pivot LOTL 282, the oldest pivot
the LOTL lists, kept in `testdata/eu`. It stands in for the Official Journal's certificates
(see "What it does not do"). The pivots are in the same folder, as their URLs name them:

```
$ tlcheck lotl --oj pivot-282-signer.pem --pivots . --time 2026-11-29T00:00:00Z eu-lotl.xml
tlcheck: the LOTL is valid
  sequence:     398, issued 2026-11-09, next update by 2027-05-02
  signed:       pivot 282 by Patrick Kremer (Signature) (sha256 d2064fdd70f6982d...)
  signed:       pivot 300 by Patrick Kremer (Signature) (sha256 d2064fdd70f6982d...)
  signed:       pivot 335 by European Commission (sha256 f7e8e4e554fb7c7a...)
  signed:       pivot 341 by EUROPEAN COMMISSION (sha256 e0a620fbb6747362...)
  signed:       pivot 378 by EUROPEAN COMMISSION (sha256 e0a620fbb6747362...)
  signed:       the LOTL by EUROPEAN COMMISSION (sha256 e0a620fbb6747362...)
  points to:    31 trusted lists
```

Without the pivots, that certificate signed nothing of the current LOTL:

```
$ tlcheck lotl --oj pivot-282-signer.pem --time 2026-11-29T00:00:00Z eu-lotl.xml
tlcheck: refused: the LOTL: the pivot LOTL https://ec.europa.eu/tools/lotl/eu-lotl-pivot-282.xml is needed and was not given
```

The United Kingdom's last list, which the Commission still publishes, is closed. It has no
next update, so it is not to be relied on now:

```
$ tlcheck list --lotl eu-lotl.xml --oj pivot-282-signer.pem --pivots . --time 2026-11-29T00:00:00Z Final_EU_TSL-UKsigned.xml
Final_EU_TSL-UKsigned.xml: refused: the list is closed: it has no next update
```

A Member State's list, Iceland's, fetched on 29 November 2026. This example is not checked
in CI, since the lists change every few weeks:

```
tlcheck list --lotl eu-lotl.xml --oj ... --pivots . IS.xml
IS: valid trusted list of Electronic Communications Office of Iceland
  sequence:     41, issued 2026-09-03, next update by 2027-03-03
  signed by:    Bjarni Hallgrímur Bjarnason (sha256 d79b88419e005f50...), as the LOTL allows
  providers:    2
  services:       2 CA/QC, granted
  services:       2 Certstatus/OCSP/QC, withdrawn
  services:       5 TSA/QTST, granted
```

`--services` lists each service; `--type CA/QC --status granted` narrows to those of a type
and status at `--time` (from the service's history where it changed). `--pem` writes the
certificates of the services chosen, ready for another verifier's trust store.
`--format json` writes everything as JSON. Exit status: 0 verified, 1 a list was refused,
2 a usage error or unreadable input.

## What is tested

- **Every trusted list in force on 29 November 2026:**
  - the LOTL and 30 of the 31 Member States' lists (Cyprus's server refused the
    connection);
  - each signature verifies, with RSA, RSA-PSS or ECDSA, SHA-256 or SHA-512;
  - Java's XML Signature implementation (the JDK's, from Apache Santuario) verifies the
    same 31;
  - for all 62 of their signed references, tlcheck's canonical form is byte for byte the
    one Java digested;
  - CI fetches the lists again on each run and verifies them all.
- **Canonicalization against Java,** on 400 documents written by
  `scripts/gen_c14n_docs.py` to exercise its hard cases:
  - default namespaces changed and undone, prefixes rebound deeper down, unused
    declarations, attributes in inherited namespaces;
  - `xml:lang` and `xml:space` at several levels;
  - every escaped character, comments and PIs inside and outside the document element,
    CDATA, and text beyond ASCII.

  Each document is canonicalized whole and from a subtree, exclusive and inclusive: 1,600
  comparisons, 1,582 byte for byte the same. The other 18 differ in one way only (a test
  checks that the rest is identical). Canonical XML 1.0 Section 2.4 says a subtree's top
  element takes an inherited `xml:` attribute from the *nearest* ancestor that has one; the
  JDK's Santuario takes the farthest. tlcheck follows the specification. This concerns only
  inclusive canonicalization of a subtree, which trusted lists do not use. 60 of the
  documents, with Java's output, are in `testdata/c14n`; CI makes all 400.
- **The pivot chain,** pivot 282 to the current LOTL. Tests also cover a missing pivot,
  unrelated certificates, the current signer trusted directly, and lists of the wrong type.
- **Tampering,** on the real LOTL:
  - a changed sequence number or URL; a changed signature value; an added element;
  - no signature; two signatures; the signature moved down a level;
  - a second element with the SignedProperties' Id, inside the Signature where the
    whole-document digest does not see it;
  - the SignedProperties reference removed, a SHA-1 digest, an external reference;
  - an extra certificate before the signer's, which is accepted, since the signer is found
    by the XAdES digest rather than by position.
- **The XML parser:**
  - XML 1.0 attribute-value normalization and line ends;
  - refusals: DTDs, other encodings, undefined entities, characters XML forbids, duplicate
    attributes (also under different prefixes), undeclared prefixes, depth;
  - fuzzed.
- **Mutation testing**: `scripts/mutate.py` has 45 mutants, each bending one rule of
  parsing, canonicalization, signature verification or trust, and all 45 are killed. The
  first run left 6 alive, each a missing test:
  - a lone carriage return;
  - a signature with no whole-document reference;
  - the RSA-PSS key and signature paths (only Germany's list, not kept here, used them);
  - a service history listed oldest first;
  - the `--status` filter.

## What it does not do

- **It does not fetch the Official Journal.** The LOTL-signing certificates are published
  there, and EUR-Lex answers automated requests with a JavaScript challenge. Give the
  certificates of the publication you trust with `--oj`. The tests trust pivot 282's signer
  instead (ADR 2).
- **It does not fetch the lists.** Download the LOTL, its pivots and the lists you need;
  CI's `lists` job shows how.
- **It does not judge certificates.** tlcheck says which services a list holds and with what
  status. Whether a given certificate or signature is qualified is a later step.
  ServiceInformationExtensions (qualifiers such as QCForESig) are read only as their URIs.
- **XML Signature only as trusted lists use it:** one enveloped signature, references to the
  whole document and to XAdES SignedProperties, X509Certificate key information. Not:
  XPath and XSLT transforms, detached or external references, KeyValue or RetrievalMethod,
  SHA-1.
- **XML only as trusted lists are written:** UTF-8, no DTD.

## Licence

MIT. The trusted lists in `testdata/eu` are the European Commission's (see
`testdata/eu/README.md`).
