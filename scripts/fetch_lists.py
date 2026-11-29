"""Download the LOTL, the pivot LOTLs it lists, and every Member State's list in XML.

    python3 scripts/fetch_lists.py OUT_DIR

Writes OUT_DIR/eu-lotl.xml, OUT_DIR/eu-lotl-pivot-N.xml and OUT_DIR/CC.xml for each
country. A list that cannot be fetched is reported and left out. Nothing here is trusted:
tlcheck verifies what was fetched.
"""

import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
NS = {"t": "http://uri.etsi.org/02231/v2#", "a": "http://uri.etsi.org/02231/v2/additionaltypes#"}
MIME = "application/vnd.etsi.tsl+xml"


def fetch(url: str, path: Path) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "tlcheck-ci"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read(64 << 20)
        path.write_bytes(data)
        print(f"{path.name}: {len(data)} bytes")
        return True
    except Exception as e:  # report and go on: one country's server is not the others'
        print(f"{path.name}: not fetched from {url}: {e}")
        return False


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    if not fetch(LOTL, out / "eu-lotl.xml"):
        sys.exit("the LOTL could not be fetched")
    data = (out / "eu-lotl.xml").read_bytes()
    # A trusted list has no document type declaration; one could only be there to expand
    # entities, which xml.etree would do.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        sys.exit("the LOTL has a document type declaration; it is not read")
    root = ET.fromstring(data)
    for uri in root.findall("t:SchemeInformation/t:SchemeInformationURI/t:URI", NS):
        if uri.text.endswith(".xml"):
            fetch(uri.text, out / uri.text.rsplit("/", 1)[1])
    for p in root.findall(".//t:PointersToOtherTSL/t:OtherTSLPointer", NS):
        territory = p.findtext(".//t:SchemeTerritory", namespaces=NS)
        if p.findtext(".//a:MimeType", namespaces=NS) == MIME and territory != "EU":
            fetch(p.findtext("t:TSLLocation", namespaces=NS), out / f"{territory}.xml")


if __name__ == "__main__":
    main()
