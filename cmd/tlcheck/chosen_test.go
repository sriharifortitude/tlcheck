package main

import (
	"testing"
	"time"

	"github.com/sriharifortitude/tlcheck/internal/tsl"
)

// The --type and --status filters, on a list made here.
func TestChosen(t *testing.T) {
	day := func(s string) time.Time { d, _ := time.Parse("2006-01-02", s); return d }
	l := &tsl.List{Providers: []tsl.Provider{{Name: "P", Services: []tsl.Service{
		{Name: "a", Type: tsl.TypePrefix + "CA/QC", Status: tsl.StatusPrefix + "granted", StatusSince: day("2020-01-01")},
		{Name: "b", Type: tsl.TypePrefix + "CA/QC", Status: tsl.StatusPrefix + "withdrawn", StatusSince: day("2024-01-01"),
			History: []tsl.Status{{Status: tsl.StatusPrefix + "granted", Since: day("2019-01-01")}}},
		{Name: "c", Type: tsl.TypePrefix + "TSA/QTST", Status: tsl.StatusPrefix + "granted", StatusSince: day("2021-01-01")},
		{Name: "d", Type: tsl.TypePrefix + "CA/QC", Status: tsl.StatusPrefix + "granted", StatusSince: day("2030-01-01")},
	}}}}
	// In 2022, b was still granted, by its history; d is not listed before 2030.
	if got := namesAt(l, &opts{now: day("2022-01-01"), statuses: multi{"granted"}}); got != "abc" {
		t.Errorf("2022: %q", got)
	}
	for want, o := range map[string]*opts{
		"abc": {now: day("2025-01-01")},
		"ab":  {now: day("2025-01-01"), types: multi{"ca/qc"}},
		"ac":  {now: day("2025-01-01"), statuses: multi{"granted"}},
		"b":   {now: day("2025-01-01"), statuses: multi{"withdrawn"}},
	} {
		if got := namesAt(l, o); got != want {
			t.Errorf("%+v: %q, want %q", o, got, want)
		}
	}
}

func namesAt(l *tsl.List, o *opts) string {
	s := ""
	for _, c := range chosen(l, o) {
		s += c.svc.Name
	}
	return s
}
