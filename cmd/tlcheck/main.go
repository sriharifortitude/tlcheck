// Command tlcheck verifies the EU's trusted lists: the list of trusted lists (LOTL), from
// the certificates the Official Journal publishes for it, and each Member State's list, from
// the LOTL. It lists the trust services they hold, and writes the certificates of the
// services you choose as PEM.
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/sriharifortitude/tlcheck/internal/tsl"
)

var version = "dev"

const usage = `tlcheck verifies the EU's trusted lists (ETSI TS 119 612).

  tlcheck lotl --oj FILE [--pivots DIR] [--time T] LOTL.xml
      Verify the list of trusted lists, from the LOTL-signing certificates the Official
      Journal published (FILE, PEM), following pivot LOTLs (in DIR, named as in their URLs)
      if the LOTL was signed with a newer certificate.

  tlcheck list --lotl LOTL.xml --oj FILE [--pivots DIR] [--time T] [what to show] TL.xml...
      Verify Member States' lists: each must be the list the LOTL points to for its country,
      signed with a certificate the LOTL gives for it, and not out of date. Then show:
        (nothing)             a summary of each list
        --services            every trust service, with its status at --time
        --pem                 the certificates of the services chosen, as PEM
        --type T              only services of this type (CA/QC, QTST, ...; repeatable)
        --status S            only services with this status at --time (granted, withdrawn...)
      --format json writes the result as JSON.

  tlcheck version

Exit status: 0 verified, 1 a list was refused, 2 usage error or unreadable input.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type usageError struct{ error }

func usagef(f string, a ...any) error { return usageError{fmt.Errorf(f, a...)} }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := args[0]
	switch cmd {
	case "version":
		fmt.Fprintf(stdout, "tlcheck %s\n", versionString())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "lotl", "list":
	default:
		fmt.Fprintf(stderr, "tlcheck: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var o opts
	fs.StringVar(&o.oj, "oj", "", "")
	fs.StringVar(&o.pivots, "pivots", "", "")
	fs.StringVar(&o.lotl, "lotl", "", "")
	fs.StringVar(&o.at, "time", "", "")
	fs.StringVar(&o.format, "format", "text", "")
	fs.BoolVar(&o.services, "services", false, "")
	fs.BoolVar(&o.pem, "pem", false, "")
	fs.Var(&o.types, "type", "")
	fs.Var(&o.statuses, "status", "")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() == 0 || (o.format != "text" && o.format != "json") || (cmd == "lotl" && fs.NArg() != 1) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	o.now = time.Now().UTC()
	if o.at != "" {
		t, err := time.Parse(time.RFC3339, o.at)
		if err != nil {
			fmt.Fprintf(stderr, "tlcheck: --time %q is not an RFC 3339 time\n", o.at)
			return 2
		}
		o.now = t
	}
	var out *bytesWriter = &bytesWriter{}
	var err error
	if cmd == "lotl" {
		err = lotlCmd(fs.Arg(0), &o, out)
	} else {
		if o.lotl == "" {
			fmt.Fprintln(stderr, "tlcheck: list needs --lotl, the LOTL that points to the lists")
			return 2
		}
		err = listCmd(fs.Args(), &o, out)
	}
	var ue usageError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "tlcheck: %v\n", err)
		return 2
	case err != nil:
		out.refused(err)
	}
	if o.pem && err == nil {
		io.WriteString(stdout, out.String()) // PEM is ASCII by construction
	} else {
		io.WriteString(stdout, safe(out.String()))
	}
	if err != nil || out.failed {
		return 1
	}
	return 0
}

type opts struct {
	oj, pivots, lotl, at, format string
	services, pem                bool
	types, statuses              multi
	now                          time.Time
}

type bytesWriter struct {
	strings.Builder
	failed bool
}

func (b *bytesWriter) refused(err error) {
	fmt.Fprintf(b, "tlcheck: refused: %v\n", err)
	b.failed = true
}

func readList(file string) (*tsl.List, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, usagef("%v", err)
	}
	l, err := tsl.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", filepath.Base(file), err)
	}
	return l, nil
}

func readPEM(file string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, usagef("--oj: %v", err)
	}
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, usagef("--oj %s: %v", file, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, usagef("--oj %s holds no PEM certificate", file)
	}
	return out, nil
}

// verifiedLOTL parses the LOTL and anchors it in the Official Journal's certificates.
func verifiedLOTL(file string, o *opts) (*tsl.List, []tsl.Step, error) {
	if o.oj == "" {
		return nil, nil, usagef("--oj is needed: the LOTL-signing certificates published in the Official Journal (PEM), which every check starts from")
	}
	oj, err := readPEM(o.oj)
	if err != nil {
		return nil, nil, err
	}
	lotl, err := readList(file)
	if err != nil {
		return nil, nil, err
	}
	pivots := map[string]*tsl.List{}
	if o.pivots != "" {
		for _, u := range lotl.PivotURIs() {
			p := filepath.Join(o.pivots, filepath.Base(u))
			if _, err := os.Stat(p); err != nil {
				continue
			}
			l, err := readList(p)
			if err != nil {
				return nil, nil, err
			}
			pivots[u] = l
		}
	}
	steps, err := tsl.AnchorLOTL(lotl, oj, pivots)
	if err != nil {
		return nil, nil, fmt.Errorf("the LOTL: %v", err)
	}
	if err := lotl.Freshness(o.now); err != nil {
		return nil, nil, fmt.Errorf("the LOTL: %v", err)
	}
	return lotl, steps, nil
}

func fingerprint(c *x509.Certificate) string {
	d := sha256.Sum256(c.Raw)
	return hex.EncodeToString(d[:8])
}

func lotlCmd(file string, o *opts, out *bytesWriter) error {
	lotl, steps, err := verifiedLOTL(file, o)
	if err != nil {
		return err
	}
	if o.format == "json" {
		var chain []map[string]string
		for _, s := range steps {
			chain = append(chain, map[string]string{"list": s.List, "signer": s.Signer.Subject.String(), "sha256": fingerprint(s.Signer)})
		}
		var ptrs []map[string]any
		for _, p := range lotl.Pointers {
			ptrs = append(ptrs, map[string]any{"territory": p.Territory, "location": p.Location, "mime_type": p.MimeType, "certificates": len(p.Certs)})
		}
		writeJSON(out, map[string]any{"valid": true, "sequence": lotl.Sequence, "issued": lotl.Issued, "next_update": lotl.NextUpdate, "chain": chain, "pointers": ptrs})
		return nil
	}
	fmt.Fprintf(out, "tlcheck: the LOTL is valid\n")
	fmt.Fprintf(out, "  sequence:     %s, issued %s, next update by %s\n", lotl.Sequence, lotl.Issued.Format("2006-01-02"), lotl.NextUpdate.Format("2006-01-02"))
	for _, s := range steps {
		fmt.Fprintf(out, "  signed:       %s by %s (sha256 %s...)\n", s.List, s.Signer.Subject.CommonName, fingerprint(s.Signer))
	}
	n := 0
	for _, p := range lotl.Pointers {
		if p.MimeType == tsl.MimeXML && p.Territory != "EU" {
			n++
		}
	}
	fmt.Fprintf(out, "  points to:    %d trusted lists\n", n)
	return nil
}

func listCmd(files []string, o *opts, out *bytesWriter) error {
	lotl, _, err := verifiedLOTL(o.lotl, o)
	if err != nil {
		return err
	}
	var all []map[string]any
	for _, f := range files {
		l, err := readList(f)
		if err == nil {
			_, err = tsl.CheckMemberList(l, lotl)
		}
		if err == nil {
			err = l.Freshness(o.now)
		}
		if err != nil {
			if o.format == "json" {
				all = append(all, map[string]any{"file": filepath.Base(f), "valid": false, "error": err.Error()})
			} else if !o.pem {
				fmt.Fprintf(out, "%s: refused: %v\n", filepath.Base(f), err)
			}
			out.failed = true
			continue
		}
		services := chosen(l, o)
		switch {
		case o.pem:
			for _, s := range services {
				for _, c := range s.svc.Certs {
					fmt.Fprintf(out, "# %s: %s (%s, %s)\n", l.Territory, ascii(s.svc.Name), tsl.Short(s.svc.Type), tsl.Short(s.status))
					pem.Encode(out, &pem.Block{Type: "CERTIFICATE", Bytes: c})
				}
			}
		case o.format == "json":
			var svcs []map[string]any
			for _, s := range services {
				svcs = append(svcs, map[string]any{"provider": s.provider, "name": s.svc.Name, "type": s.svc.Type, "status": s.status, "certificates": len(s.svc.Certs)})
			}
			all = append(all, map[string]any{"file": filepath.Base(f), "valid": true, "territory": l.Territory, "sequence": l.Sequence,
				"issued": l.Issued, "next_update": l.NextUpdate, "signer": l.Signature.Signer.Subject.String(), "services": svcs})
		default:
			summary(out, l, services, o)
		}
	}
	if o.format == "json" && !o.pem {
		writeJSON(out, all)
	}
	return nil
}

type choice struct {
	provider string
	svc      tsl.Service
	status   string
}

// chosen are the services the --type and --status filters let through, with their status
// at the time of verification.
func chosen(l *tsl.List, o *opts) []choice {
	var out []choice
	for _, p := range l.Providers {
		for _, s := range p.Services {
			status, ok := s.StatusAt(o.now)
			if !ok {
				continue // not yet listed at that time
			}
			if len(o.types) > 0 && !matches(o.types, tsl.Short(s.Type)) {
				continue
			}
			if len(o.statuses) > 0 && !matches(o.statuses, tsl.Short(status)) {
				continue
			}
			out = append(out, choice{p.Name, s, status})
		}
	}
	return out
}

func matches(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func summary(out io.Writer, l *tsl.List, services []choice, o *opts) {
	fmt.Fprintf(out, "%s: valid trusted list of %s\n", l.Territory, l.Operator)
	fmt.Fprintf(out, "  sequence:     %s, issued %s, next update by %s\n", l.Sequence, l.Issued.Format("2006-01-02"), l.NextUpdate.Format("2006-01-02"))
	fmt.Fprintf(out, "  signed by:    %s (sha256 %s...), as the LOTL allows\n", l.Signature.Signer.Subject.CommonName, fingerprint(l.Signature.Signer))
	fmt.Fprintf(out, "  providers:    %d\n", len(l.Providers))
	counts := map[string]int{}
	for _, s := range services {
		counts[tsl.Short(s.svc.Type)+", "+tsl.Short(s.status)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !o.services {
		for _, k := range keys {
			fmt.Fprintf(out, "  services:     %3d %s\n", counts[k], k)
		}
		return
	}
	for _, s := range services {
		fmt.Fprintf(out, "  %-12s %-10s %s / %s\n", tsl.Short(s.svc.Type), tsl.Short(s.status), s.provider, s.svc.Name)
	}
}

func writeJSON(out io.Writer, v any) {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// ascii keeps a PEM comment line to printable ASCII.
func ascii(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// safe escapes what a terminal would act on: the lists carry text from many operators.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// versionString is the version set when linking, or else the one Go recorded for the module
// the binary was built from: "v0.1.1" for go install ...@v0.1.1, or one made from the
// repository's history for a local build.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
