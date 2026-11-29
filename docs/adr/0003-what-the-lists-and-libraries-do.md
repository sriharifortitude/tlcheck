# 3. What real lists and libraries do, and what tlcheck does about it

| Case | What was found | What tlcheck does |
|---|---|---|
| Inherited `xml:` attributes in inclusive canonicalization of a subtree | Canonical XML 1.0 Section 2.4: "All element nodes along E's ancestor axis are examined for nearest occurrences of attributes in the xml namespace." The JDK's Santuario takes the farthest. 18 of 400 generated documents show it. | Follows the specification. The test checks that, with that one value swapped, the outputs are identical. Trusted lists use exclusive canonicalization, which inherits no `xml:` attributes. |
| RSASSA-PSS keys | Germany's list is signed with RSA-PSS (sha256-rsa-MGF1) by a certificate whose key algorithm is id-RSASSA-PSS (RFC 4055), which Go's `crypto/x509` does not read. | Reads the RSA key from the certificate itself (RFC 8017 RSAPublicKey). The salt is as long as the hash (RFC 6931 Section 2.3.10). |
| Unreadable service certificates | A certificate of a service in Germany's list has an RSA modulus encoded as a negative number, which `crypto/x509` refuses. | The list stays valid. The certificate is kept as listed, exported as listed, and its failure is recorded with the service. |
| A closed list | The United Kingdom's last list, still published by the Commission, has no NextUpdate. | Refused as closed: TS 119 612 gives no list without a next update to rely on. Its signature still verifies. |
| The signer among several certificates | KeyInfo may hold more than one certificate. | The signer is the one the XAdES SigningCertificate digest names, never the first by position. |
| An element with the SignedProperties' Id twice | A copy inside the Signature escapes the whole-document digest. | Refused: a reference whose target is ambiguous does not verify. |
| SHA-1 | Allowed by XML Signature, used by none of the lists. | Refused. |
