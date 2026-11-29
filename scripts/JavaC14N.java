// The oracle for tlcheck's canonicalization: the JDK's own Apache Santuario canonicalizer,
// the one its XML Signature implementation uses.
//
//   java --add-exports java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED \
//        --add-exports java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED \
//        scripts/JavaC14N.java OUT_DIR DOC.xml...
//
// For each document it writes OUT_DIR/NAME.{exc,inc}-{doc,sub}:
//   exc-doc  the whole document, without comments, Exclusive XML Canonicalization 1.0
//   inc-doc  the same, Canonical XML 1.0
//   exc-sub  the element with Id="target" and what is beneath it, as a signature reference
//            (URI "#target") with Exclusive XML Canonicalization digests it
//   inc-sub  the same with Canonical XML 1.0, which carries the ancestors' namespaces and
//            xml: attributes onto the element
import java.io.*;
import java.nio.file.*;
import java.security.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.*;
import javax.xml.crypto.dsig.spec.*;
import javax.xml.parsers.*;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

public class JavaC14N {
    public static void main(String[] args) throws Exception {
        Init.init();
        PrivateKey key = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        Path out = Paths.get(args[0]);
        Canonicalizer exc = Canonicalizer.getInstance(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        Canonicalizer inc = Canonicalizer.getInstance(Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS);
        for (int i = 1; i < args.length; i++) {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            Document doc = dbf.newDocumentBuilder().parse(new File(args[i]));
            Element target = null;
            NodeList all = doc.getElementsByTagNameNS("*", "*");
            for (int j = 0; j < all.getLength(); j++) {
                Element e = (Element) all.item(j);
                if ("target".equals(e.getAttribute("Id"))) target = e;
            }
            String name = new File(args[i]).getName();
            write(out.resolve(name + ".exc-doc"), exc, doc);
            write(out.resolve(name + ".inc-doc"), inc, doc);
            // A subtree is canonicalized the way a signature reference to it is: called
            // directly on an element, this canonicalizer leaves out the namespaces the element
            // inherits, which Canonical XML 1.0 renders; through a Reference it renders them.
            target.setIdAttribute("Id", true);
            XMLSignatureFactory f = XMLSignatureFactory.getInstance("DOM");
            DigestMethod sha256 = f.newDigestMethod(DigestMethod.SHA256, null);
            java.util.List<Reference> refs = java.util.List.of(
                f.newReference("#target", sha256, java.util.List.of(f.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)), null, "exc-sub"),
                f.newReference("#target", sha256, java.util.List.of(f.newTransform(CanonicalizationMethod.INCLUSIVE, (TransformParameterSpec) null)), null, "inc-sub"));
            SignedInfo si = f.newSignedInfo(f.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
                f.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null), refs);
            DOMSignContext ctx = new DOMSignContext(key, doc.getDocumentElement());
            ctx.setProperty("javax.xml.crypto.dsig.cacheReference", Boolean.TRUE);
            f.newXMLSignature(si, null).sign(ctx);
            for (Reference r : refs) {
                Files.copy(r.getDigestInputStream(), out.resolve(name + "." + r.getId()), StandardCopyOption.REPLACE_EXISTING);
            }
        }
        System.out.println((args.length - 1) + " documents canonicalized");
    }

    static void write(Path p, Canonicalizer c, Node n) throws Exception {
        try (OutputStream os = Files.newOutputStream(p)) {
            c.canonicalizeSubtree(n, os);
        }
    }
}
