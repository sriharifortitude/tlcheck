# 2. Trust starts at the Official Journal, and the verifier brings it

## Context

The LOTL carries its own signing certificates, in its pointer to itself, but a document
cannot vouch for itself. Implementing Decision (EU) 2015/1505 has the Commission publish
the LOTL-signing certificates in the Official Journal of the EU. When the certificates
change, it publishes a pivot LOTL, signed with a certificate already announced, that names
the new ones. The Commission's "LOTL Pivot Mechanism Explanation" describes the chain.

The current LOTL (sequence 398) lists, most recent first:
- the latest Official Journal publication (C/2026/1944);
- pivots 378, 341, 335, 300 and 282;
- the publication before that (OJ C 276, 16.8.2019).

EUR-Lex answers automated requests for these publications with a JavaScript challenge.
tlcheck does not try to get past it.

## Decision

- The verifier gives the Official Journal's certificates (`--oj`, PEM) and the pivots
  (`--pivots`). tlcheck fetches neither.
- If the LOTL was signed with one of the Official Journal's certificates, that suffices.
  Otherwise the pivots are followed from the oldest listed. Each must be signed with a
  certificate trusted at that point, and its own pointer then names the trusted ones. The
  LOTL must be signed with one of those the last pivot names.

  The chain may start at any pivot, so the certificates of an older or a newer publication
  both work. An error is reported from the chain that starts at the oldest pivot, the one
  the LOTL describes.
- A Member State's list must be signed with a certificate the LOTL's pointer for that
  country gives.
- The tests trust the certificate that signed pivot 282, kept in `testdata/eu`, in place
  of the Official Journal's. They check the chain from there to the current LOTL, five
  pivots long.

## Consequences

Whether the starting certificates are the Official Journal's is the verifier's to
establish. The README says so, and says the tests could not.
