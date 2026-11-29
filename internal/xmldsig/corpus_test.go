package xmldsig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sriharifortitude/tlcheck/internal/xmltree"
)

// TestCorpus verifies every trusted list in TLCHECK_CORPUS (the LOTL and the national lists).
func TestCorpus(t *testing.T) {
	dir := os.Getenv("TLCHECK_CORPUS")
	if dir == "" {
		t.Skip("set TLCHECK_CORPUS")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.xml"))
	for _, f := range files {
		data, _ := os.ReadFile(f)
		doc, err := xmltree.Parse(data)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		r, err := Verify(doc)
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		t.Logf("%s: %s, signed by %s at %s", filepath.Base(f), r.SignatureMethod[len(r.SignatureMethod)-12:], r.Signer.Subject.CommonName, r.SigningTime.Format("2006-01-02"))
	}
}
