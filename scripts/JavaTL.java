// Verifies trusted lists with the JDK's XML Signature implementation (Apache Santuario), for
// comparison with tlcheck.
//
//   DUMP=DIR java scripts/JavaTL.java LIST.xml...
//
// prints whether each signature and each reference verifies, and with DUMP set writes the
// bytes each reference digested as DIR/NAME.refN.
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import javax.xml.crypto.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.*;
import javax.xml.crypto.dsig.keyinfo.*;
import javax.xml.parsers.*;
import org.w3c.dom.*;

public class JavaTL {
    public static void main(String[] args) throws Exception {
        for (String f : args) {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            Document doc = dbf.newDocumentBuilder().parse(new File(f));
            NodeList nl = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
            Element sigEl = (Element) nl.item(0);
            // XAdES SignedProperties are referenced by Id; register Id attributes.
            NodeList all = doc.getElementsByTagNameNS("*", "*");
            for (int i = 0; i < all.getLength(); i++) {
                Element e = (Element) all.item(i);
                if (e.hasAttribute("Id")) e.setIdAttribute("Id", true);
            }
            DOMValidateContext ctx = new DOMValidateContext(new KeySelector() {
                public KeySelectorResult select(KeyInfo ki, Purpose p, AlgorithmMethod m, XMLCryptoContext c) throws KeySelectorException {
                    for (Object o : ki.getContent()) {
                        if (o instanceof X509Data) {
                            for (Object x : ((X509Data) o).getContent()) {
                                if (x instanceof X509Certificate) {
                                    PublicKey k = ((X509Certificate) x).getPublicKey();
                                    return () -> k;
                                }
                            }
                        }
                    }
                    throw new KeySelectorException("no certificate");
                }
            }, sigEl);
            ctx.setProperty("javax.xml.crypto.dsig.cacheReference", Boolean.TRUE);
            ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.FALSE);
            XMLSignature sig = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
            boolean ok = sig.validate(ctx);
            boolean sv = sig.getSignatureValue().validate(ctx);
            StringBuilder refs = new StringBuilder();
            int i = 0;
            for (Object o : sig.getSignedInfo().getReferences()) {
                Reference r = (Reference) o;
                boolean rv = r.validate(ctx);
                refs.append(" ref").append(i).append("=").append(rv);
                InputStream in = r.getDigestInputStream();
                if (in != null && System.getenv("DUMP") != null) {
                    Files.copy(in, Paths.get(System.getenv("DUMP"), new File(f).getName() + ".ref" + i), StandardCopyOption.REPLACE_EXISTING);
                }
                i++;
            }
            System.out.println(new File(f).getName() + " valid=" + ok + " signature=" + sv + refs);
        }
    }
}
