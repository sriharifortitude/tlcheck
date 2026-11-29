package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const eu = "../../testdata/eu/"

func cli(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

var anchor = []string{"--oj", eu + "pivot-282-signer.pem", "--pivots", eu, "--time", "2026-11-29T00:00:00Z"}

func TestLOTL(t *testing.T) {
	code, out, _ := cli(append(append([]string{"lotl"}, anchor...), eu+"eu-lotl.xml")...)
	if code != 0 || !strings.Contains(out, "the LOTL is valid") || !strings.Contains(out, "signed:       pivot 300") || !strings.Contains(out, "points to:    31 trusted lists") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// Without the pivots, the Official Journal's certificate signed none of it.
	code, out, _ = cli("lotl", "--oj", eu+"pivot-282-signer.pem", "--time", "2026-11-29T00:00:00Z", eu+"eu-lotl.xml")
	if code != 1 || !strings.Contains(out, "refused") || !strings.Contains(out, "pivot LOTL") {
		t.Errorf("no pivots: exit %d\n%s", code, out)
	}
	// After its next update was due.
	code, out, _ = cli("lotl", "--oj", eu+"pivot-282-signer.pem", "--pivots", eu, "--time", "2027-06-01T00:00:00Z", eu+"eu-lotl.xml")
	if code != 1 || !strings.Contains(out, "out of date") {
		t.Errorf("late: exit %d\n%s", code, out)
	}
	code, out, _ = cli(append(append([]string{"lotl", "--format", "json"}, anchor...), eu+"eu-lotl.xml")...)
	var r struct {
		Valid    bool
		Sequence string
		Chain    []map[string]string
	}
	if json.Unmarshal([]byte(out), &r); code != 0 || !r.Valid || r.Sequence != "398" || len(r.Chain) != 6 {
		t.Errorf("json: exit %d\n%s", code, out)
	}
}

func TestClosedList(t *testing.T) {
	code, out, _ := cli(append(append([]string{"list", "--lotl", eu + "eu-lotl.xml"}, anchor...), eu+"Final_EU_TSL-UKsigned.xml")...)
	if code != 1 || !strings.Contains(out, "refused: the list is closed") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{}, {"frobnicate"}, {"lotl"}, {"lotl", "a", "b"},
		{"lotl", eu + "eu-lotl.xml"},                                      // no --oj
		{"list", "--oj", eu + "pivot-282-signer.pem", eu + "eu-lotl.xml"}, // no --lotl
		{"lotl", "--oj", eu + "eu-lotl.xml", eu + "eu-lotl.xml"},          // --oj not PEM
		{"lotl", "--oj", eu + "pivot-282-signer.pem", "--time", "soon", eu + "eu-lotl.xml"},
		{"lotl", "--oj", eu + "pivot-282-signer.pem", "missing.xml"},
	} {
		if code, _, _ := cli(args...); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
	if code, out, _ := cli("version"); code != 0 || !strings.HasPrefix(out, "tlcheck ") {
		t.Errorf("version %d %s", code, out)
	}
}

// TestMemberLists runs over the Member States' lists in TLCHECK_CORPUS, which change too
// often to keep here: CI fetches them on each run.
func TestMemberLists(t *testing.T) {
	dir := os.Getenv("TLCHECK_CORPUS")
	if dir == "" {
		t.Skip("set TLCHECK_CORPUS to a folder holding eu-lotl.xml, its pivots, and Member States' lists")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "[A-Z][A-Z].xml"))
	args := []string{"list", "--lotl", filepath.Join(dir, "eu-lotl.xml"), "--oj", eu + "pivot-282-signer.pem", "--pivots", dir}
	code, out, _ := cli(append(args, files...)...)
	valid := strings.Count(out, ": valid trusted list of ")
	t.Logf("%d of %d lists valid (exit %d)\n%s", valid, len(files), code, out)
	if valid == 0 {
		t.Fatal("no list verified")
	}
	// PEM output: every block a certificate.
	_, out, _ = cli(append(append(args, "--pem", "--type", "CA/QC", "--status", "granted"), files[0])...)
	rest, n := []byte(out), 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			t.Errorf("PEM block %s", b.Type)
		}
		n++
	}
	t.Logf("%s: %d CA/QC certificates, granted", filepath.Base(files[0]), n)
}

func TestSafe(t *testing.T) {
	if got := safe("a\x1b[2J\u202eb\n"); got != `a\u001b[2J\u202eb`+"\n" {
		t.Errorf("%q", got)
	}
}
