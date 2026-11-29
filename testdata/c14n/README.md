# Canonicalization fixtures

`doc-0000.xml` to `doc-0059.xml` are the first 60 documents `scripts/gen_c14n_docs.py`
writes. Each `.exc-doc`, `.inc-doc`, `.exc-sub` and `.inc-sub` file is the canonical form
the JDK's XML Signature implementation (Apache Santuario) gave, by
`scripts/JavaC14N.java`. CI writes and compares all 400.
