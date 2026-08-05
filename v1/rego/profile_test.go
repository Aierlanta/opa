// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"slices"
	"strings"
	"testing"
)

func TestEvalProfileNilReceiver(t *testing.T) {
	t.Parallel()

	var p *EvalProfile
	if p.Stat("data.x") != nil {
		t.Fatal("expected nil Stat")
	}
	if p.RulePaths() != nil {
		t.Fatal("expected nil RulePaths")
	}
	if p.SuccessRate("data.x") != 0 {
		t.Fatal("expected 0 SuccessRate")
	}
	if p.OverallSuccessRate() != 0 {
		t.Fatal("expected 0 OverallSuccessRate")
	}
	if p.HotRules(1) != nil {
		t.Fatal("expected nil HotRules")
	}
	if p.FailedRules() != nil {
		t.Fatal("expected nil FailedRules")
	}
	if p.SucceededRules() != nil {
		t.Fatal("expected nil SucceededRules")
	}
	if p.Packages() != nil {
		t.Fatal("expected nil Packages")
	}
	if p.FilterByPackage("data.x") != nil {
		t.Fatal("expected nil FilterByPackage")
	}
	if p.Merge(nil) != nil {
		t.Fatal("expected nil Merge of two nils")
	}
	if p.PackageStats() != nil {
		t.Fatal("expected nil PackageStats")
	}
	if p.ContainsRule("data.x") {
		t.Fatal("expected ContainsRule false")
	}
	if p.Summary() != "profile: disabled" {
		t.Fatalf("unexpected Summary: %q", p.Summary())
	}
	if !p.Equal(nil) {
		t.Fatal("expected two nils Equal")
	}
	if p.Equal(newEvalProfile()) {
		t.Fatal("nil should not Equal non-nil")
	}
	if p.String() != "<nil>" {
		t.Fatalf("unexpected String: %q", p.String())
	}
	if p.Diff(newEvalProfile()) != nil {
		t.Fatal("expected nil Diff from nil receiver")
	}

	var d *ProfileDiff
	if d.HasChanges() {
		t.Fatal("expected HasChanges false on nil diff")
	}

	var s *RuleStat
	if s.SuccessRate() != 0 {
		t.Fatal("expected 0 RuleStat.SuccessRate")
	}
	if s.String() != "<nil>" {
		t.Fatalf("unexpected RuleStat.String: %q", s.String())
	}
}

func TestEvalProfileMethods(t *testing.T) {
	t.Parallel()

	p := newEvalProfile()
	p.stats["data.authz.allow"] = &RuleStat{Evals: 4, Successes: 2}
	p.stats["data.authz.deny"] = &RuleStat{Evals: 2, Successes: 0}
	p.stats["data.other.ok"] = &RuleStat{Evals: 1, Successes: 1}

	if got := p.Stat("data.authz.allow"); got == nil || got.Evals != 4 || got.Successes != 2 {
		t.Fatalf("unexpected Stat: %#v", got)
	}
	if p.Stat("missing") != nil {
		t.Fatal("expected nil for missing rule")
	}

	paths := p.RulePaths()
	if len(paths) != 3 || paths[0] != "data.authz.allow" || paths[1] != "data.authz.deny" || paths[2] != "data.other.ok" {
		t.Fatalf("unexpected RulePaths: %v", paths)
	}

	if p.SuccessRate("data.authz.allow") != 0.5 {
		t.Fatalf("unexpected SuccessRate: %v", p.SuccessRate("data.authz.allow"))
	}
	if p.SuccessRate("missing") != 0 {
		t.Fatal("expected 0 for missing SuccessRate")
	}
	if p.OverallSuccessRate() != float64(3)/float64(7) {
		t.Fatalf("unexpected OverallSuccessRate: %v", p.OverallSuccessRate())
	}

	hot := p.HotRules(2)
	if len(hot) != 2 || hot[0] != "data.authz.allow" || hot[1] != "data.authz.deny" {
		t.Fatalf("unexpected HotRules: %v", hot)
	}
	if p.HotRules(10) != nil {
		t.Fatal("expected nil HotRules when none qualify")
	}

	failed := p.FailedRules()
	if len(failed) != 1 || failed[0] != "data.authz.deny" {
		t.Fatalf("unexpected FailedRules: %v", failed)
	}

	succeeded := p.SucceededRules()
	if len(succeeded) != 2 || succeeded[0] != "data.authz.allow" || succeeded[1] != "data.other.ok" {
		t.Fatalf("unexpected SucceededRules: %v", succeeded)
	}

	pkgs := p.Packages()
	if len(pkgs) != 2 || pkgs[0] != "data.authz" || pkgs[1] != "data.other" {
		t.Fatalf("unexpected Packages: %v", pkgs)
	}

	filtered := p.FilterByPackage("data.authz")
	if filtered == nil || len(filtered.stats) != 2 {
		t.Fatalf("unexpected FilterByPackage: %#v", filtered)
	}
	if filtered.Stat("data.authz.allow") == p.Stat("data.authz.allow") {
		t.Fatal("FilterByPackage should deep-copy stats")
	}
	filtered.Stat("data.authz.allow").Evals = 99
	if p.Stat("data.authz.allow").Evals != 4 {
		t.Fatal("mutating filtered profile should not affect original")
	}

	pkgStats := p.PackageStats()
	if pkgStats["data.authz"].Evals != 6 || pkgStats["data.authz"].Successes != 2 {
		t.Fatalf("unexpected PackageStats authz: %#v", pkgStats["data.authz"])
	}
	if pkgStats["data.other"].Evals != 1 || pkgStats["data.other"].Successes != 1 {
		t.Fatalf("unexpected PackageStats other: %#v", pkgStats["data.other"])
	}

	if !p.ContainsRule("data.authz.allow") || p.ContainsRule("missing") {
		t.Fatal("unexpected ContainsRule")
	}

	if p.Summary() != "profile: 3 rules, 7 evals, 3 successes" {
		t.Fatalf("unexpected Summary: %q", p.Summary())
	}

	str := p.String()
	if !strings.HasPrefix(str, "Profile:\n") {
		t.Fatalf("unexpected String prefix: %q", str)
	}
	if !strings.Contains(str, "  data.authz.allow: evals=4 successes=2\n") {
		t.Fatalf("unexpected String contents: %q", str)
	}

	stat := p.Stat("data.authz.allow")
	if stat.SuccessRate() != 0.5 {
		t.Fatalf("unexpected RuleStat.SuccessRate: %v", stat.SuccessRate())
	}
	if stat.String() != "evals=4 successes=2" {
		t.Fatalf("unexpected RuleStat.String: %q", stat.String())
	}
}

func TestEvalProfileMergeDiffEqual(t *testing.T) {
	t.Parallel()

	a := newEvalProfile()
	a.stats["data.a.r"] = &RuleStat{Evals: 1, Successes: 1}
	a.stats["data.a.s"] = &RuleStat{Evals: 2, Successes: 0}

	b := newEvalProfile()
	b.stats["data.a.r"] = &RuleStat{Evals: 3, Successes: 2}
	b.stats["data.a.t"] = &RuleStat{Evals: 1, Successes: 1}

	if a.Merge(nil) != a {
		t.Fatal("Merge with nil other should return receiver")
	}
	var nilP *EvalProfile
	if nilP.Merge(a) != a {
		t.Fatal("Merge with nil receiver should return other")
	}

	merged := a.Merge(b)
	if merged.Stat("data.a.r").Evals != 4 || merged.Stat("data.a.r").Successes != 3 {
		t.Fatalf("unexpected merged r: %#v", merged.Stat("data.a.r"))
	}
	if merged.Stat("data.a.s").Evals != 2 || merged.Stat("data.a.t").Evals != 1 {
		t.Fatalf("unexpected merged sides: %#v %#v", merged.Stat("data.a.s"), merged.Stat("data.a.t"))
	}

	diff := a.Diff(b)
	if !diff.HasChanges() {
		t.Fatal("expected HasChanges")
	}
	if diff.Added["data.a.t"] == nil || diff.Added["data.a.t"].Evals != 1 {
		t.Fatalf("unexpected Added: %#v", diff.Added)
	}
	if diff.Removed["data.a.s"] == nil || diff.Removed["data.a.s"].Evals != 2 {
		t.Fatalf("unexpected Removed: %#v", diff.Removed)
	}
	if delta := diff.Changed["data.a.r"]; delta == nil || delta.EvalsDelta != 2 || delta.SuccessesDelta != 1 {
		t.Fatalf("unexpected Changed: %#v", diff.Changed)
	}

	same := newEvalProfile()
	same.stats["data.a.r"] = &RuleStat{Evals: 1, Successes: 1}
	same.stats["data.a.s"] = &RuleStat{Evals: 2, Successes: 0}
	if !a.Equal(same) {
		t.Fatal("expected Equal")
	}
	emptyDiff := a.Diff(same)
	if emptyDiff.HasChanges() {
		t.Fatal("expected no changes for equal profiles")
	}
	if emptyDiff.Added != nil || emptyDiff.Removed != nil || emptyDiff.Changed != nil {
		t.Fatalf("expected nil maps for empty diff: %#v", emptyDiff)
	}
}

func TestRuleEvalProfiling(t *testing.T) {
	module := `package authz

allow if input.user == "alice"
allow if input.admin == true
deny if input.user == "bob"
`

	t.Run("disabled leaves Profile nil", func(t *testing.T) {
		r := New(
			Query("data.authz.allow"),
			Module("authz.rego", module),
			Input(map[string]any{"user": "alice"}),
		)
		rs, err := r.Eval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 {
			t.Fatal("expected results")
		}
		if rs[0].Profile != nil {
			t.Fatal("expected nil Profile when disabled")
		}
	})

	t.Run("enabled tracks evals and successes", func(t *testing.T) {
		r := New(
			Query("data.authz.allow"),
			Module("authz.rego", module),
			Input(map[string]any{"user": "alice"}),
			EnableRuleProfile(true),
		)
		rs, err := r.Eval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 || rs[0].Profile == nil {
			t.Fatal("expected Profile")
		}
		p := rs[0].Profile
		if !p.ContainsRule("data.authz.allow") {
			t.Fatalf("expected allow in profile, got %v", p.RulePaths())
		}
		stat := p.Stat("data.authz.allow")
		if stat.Evals < 1 || stat.Successes < 1 {
			t.Fatalf("unexpected allow stats: %v", stat)
		}
	})

	t.Run("failed rules appear", func(t *testing.T) {
		// Use a rule body that is entered then fails. Ref-equality indexing can
		// skip rules like `deny if input.user == "bob"` without an Enter event.
		failMod := `package authz
deny if false
`
		r := New(
			Query("data.authz.deny"),
			Module("authz.rego", failMod),
			EnableRuleProfile(true),
		)
		pq, err := r.PrepareForEval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(t.Context(), EvalRuleProfile(true), EvalRuleIndexing(false))
		if err != nil {
			t.Fatal(err)
		}
		var p *EvalProfile
		if len(rs) > 0 {
			p = rs[0].Profile
		}
		if p == nil {
			t.Fatal("expected Profile for failed rule evaluation")
		}
		stat := p.Stat("data.authz.deny")
		if stat == nil || stat.Evals < 1 {
			t.Fatalf("expected deny tracked with evals, got %v", p.RulePaths())
		}
		if stat.Successes != 0 {
			t.Fatalf("expected deny to have 0 successes, got %v", stat)
		}
		if !slices.Contains(p.FailedRules(), "data.authz.deny") {
			t.Fatalf("expected deny in FailedRules, got %v", p.FailedRules())
		}
	})

	t.Run("EvalRuleProfile on prepared query", func(t *testing.T) {
		r := New(
			Query("data.authz.allow"),
			Module("authz.rego", module),
		)
		pq, err := r.PrepareForEval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(t.Context(),
			EvalInput(map[string]any{"user": "alice"}),
			EvalRuleProfile(true),
		)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 || rs[0].Profile == nil {
			t.Fatal("expected Profile from EvalRuleProfile")
		}
	})

	t.Run("EnableRuleProfile inherited by prepared query", func(t *testing.T) {
		r := New(
			Query("data.authz.allow"),
			Module("authz.rego", module),
			Input(map[string]any{"user": "alice"}),
			EnableRuleProfile(true),
		)
		pq, err := r.PrepareForEval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 || rs[0].Profile == nil {
			t.Fatal("expected Profile inherited from EnableRuleProfile")
		}
	})

	t.Run("multiple definitions increment evals", func(t *testing.T) {
		mod := `package test
p if false
p if false
p if true
`
		r := New(
			Query("data.test.p"),
			Module("test.rego", mod),
			EnableRuleProfile(true),
		)
		pq, err := r.PrepareForEval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(t.Context(), EvalRuleProfile(true), EvalRuleIndexing(false), EvalEarlyExit(false))
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 || rs[0].Profile == nil {
			t.Fatal("expected Profile")
		}
		stat := rs[0].Profile.Stat("data.test.p")
		if stat == nil || stat.Evals != 3 {
			t.Fatalf("expected 3 evals (one per definition), got %v", stat)
		}
		if stat.Successes != 1 {
			t.Fatalf("expected 1 success, got %v", stat)
		}
	})

	t.Run("nested rule calls are tracked", func(t *testing.T) {
		mod := `package test
p if q
q if true
`
		r := New(
			Query("data.test.p"),
			Module("test.rego", mod),
			EnableRuleProfile(true),
		)
		rs, err := r.Eval(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		p := rs[0].Profile
		if !p.ContainsRule("data.test.p") || !p.ContainsRule("data.test.q") {
			t.Fatalf("expected p and q tracked, got %v", p.RulePaths())
		}
		if p.Stat("data.test.p").Successes < 1 || p.Stat("data.test.q").Successes < 1 {
			t.Fatalf("expected successes for p and q: %s", p)
		}
	})
}
