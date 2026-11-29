# The Commission's lists

As published by the European Commission on 29 November 2026:

- `eu-lotl.xml`: the EU list of trusted lists, sequence 398, from
  https://ec.europa.eu/tools/lotl/eu-lotl.xml
- `eu-lotl-pivot-{282,300,335,341,378}.xml`: the pivot LOTLs it lists, from
  https://ec.europa.eu/tools/lotl/
- `Final_EU_TSL-UKsigned.xml`: the United Kingdom's last trusted list, closed, from
  https://ec.europa.eu/tools/lotl/Final_EU_TSL-UKsigned.xml
- `pivot-282-signer.pem`: the certificate in the signature of pivot 282, taken from it. The
  tests use it where the Official Journal's LOTL-signing certificates would be.

Commission documents may be reused with acknowledgement of the source (Commission Decision
2011/833/EU). The Member States' lists are not kept here: they change often, and CI fetches
them.
