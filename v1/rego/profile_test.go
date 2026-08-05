// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"slices"
	"testing"
)

func TestEvalProfileNilReceiver(t *testing.T) {
	var p *EvalProfile

	if p.Stat("data.a.b") != nil {
		t.Fatal("expected nil Stat")
	}
	if p.RulePaths() != nil {
		t.Fatal("expected nil RulePaths")
	}
	if p.SuccessRate("data.a.b") != 0 {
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
	if p.FilterByPackage("data.a") != nil {
		t.Fatal("expected nil FilterByPackage")
	}
	if p.PackageStats() != nil {
		t.Fatal("expected nil PackageStats")
	}
	if p.ContainsRule("data.a.b") {
		t.Fatal("expected ContainsRule false")
	}
	if p.Summary() != "profile: disabled" {
		t.Fatalf("unexpected Summary: %q", p.Summary())
	}
	if p.String() != "<nil>" {
		t.Fatalf("unexpected String: %q", p.String())
	}
	if p.Diff(newEvalProfile()) != nil {
		t.Fatal("expected nil Diff")
	}
	if !p.Equal(nil) {
		t.Fatal("expected nil Equal nil")
	}
	if p.Equal(newEvalProfile()) {
		t.Fatal("expected nil not Equal non-nil")
	}
	if p.Merge(nil) != nil {
		t.Fatal("expected Merge(nil,nil) nil")
	}
	other := newEvalProfile()
	other.recordEval("data.a.b")
	if p.Merge(other) != other {
		t.Fatal("expected Merge to return non-nil side")
	}
}

func TestRuleStatNilReceiver(t *testing.T) {
	var s *RuleStat
	if s.SuccessRate() != 0 {
		t.Fatal("expected 0")
	}
	if s.String() != "<nil>" {
		t.Fatalf("unexpected String: %q", s.String())
	}
}

func TestProfileDiffNilReceiver(t *testing.T) {
	var d *ProfileDiff
	if d.HasChanges() {
		t.Fatal("expected false")
	}
}

func TestEvalProfileMethods(t *testing.T) {
	p := newEvalProfile()
	p.recordEval("data.authz.allow")
	p.recordEval("data.authz.allow")
	p.recordSuccess("data.authz.allow")
	p.recordEval("data.authz.deny")
	p.recordEval("data.http.allow")
	p.recordEval("data.http.allow")
	p.recordSuccess("data.http.allow")
	p.recordSuccess("data.http.allow")

	if got := p.Stat("data.authz.allow"); got == nil || got.Evals != 2 || got.Successes != 1 {
		t.Fatalf("unexpected allow stat: %v", got)
	}
	if p.Stat("missing") != nil {
		t.Fatal("expected nil for missing")
	}

	if exp, act := []string{"data.authz.allow", "data.authz.deny", "data.http.allow"}, p.RulePaths(); !slices.Equal(exp, act) {
		t.Fatalf("RulePaths: expected %v, got %v", exp, act)
	}

	if got := p.SuccessRate("data.authz.allow"); got != 0.5 {
		t.Fatalf("SuccessRate: expected 0.5, got %v", got)
	}
	if p.SuccessRate("data.authz.deny") != 0 {
		t.Fatal("expected 0 success rate for deny")
	}
	if p.SuccessRate("missing") != 0 {
		t.Fatal("expected 0 for missing")
	}

	// 1+0+2 successes / 2+1+2 evals = 3/5
	if got := p.OverallSuccessRate(); got != float64(3)/float64(5) {
		t.Fatalf("OverallSuccessRate: expected %v, got %v (stats=%v)", float64(3)/float64(5), got, p.String())
	}

	if exp, act := []string{"data.authz.allow", "data.http.allow"}, p.HotRules(2); !slices.Equal(exp, act) {
		t.Fatalf("HotRules: expected %v, got %v", exp, act)
	}
	if p.HotRules(10) != nil {
		t.Fatal("expected nil HotRules")
	}

	if exp, act := []string{"data.authz.deny"}, p.FailedRules(); !slices.Equal(exp, act) {
		t.Fatalf("FailedRules: expected %v, got %v", exp, act)
	}
	if exp, act := []string{"data.authz.allow", "data.http.allow"}, p.SucceededRules(); !slices.Equal(exp, act) {
		t.Fatalf("SucceededRules: expected %v, got %v", exp, act)
	}

	if exp, act := []string{"data.authz", "data.http"}, p.Packages(); !slices.Equal(exp, act) {
		t.Fatalf("Packages: expected %v, got %v", exp, act)
	}

	filtered := p.FilterByPackage("data.authz")
	if exp, act := []string{"data.authz.allow", "data.authz.deny"}, filtered.RulePaths(); !slices.Equal(exp, act) {
		t.Fatalf("FilterByPackage paths: expected %v, got %v", exp, act)
	}
	// deep copy
	filtered.Stat("data.authz.allow").Evals = 99
	if p.Stat("data.authz.allow").Evals != 2 {
		t.Fatal("FilterByPackage should deep-copy stats")
	}

	pkgStats := p.PackageStats()
	if got := pkgStats["data.authz"]; got == nil || got.Evals != 3 || got.Successes != 1 {
		t.Fatalf("unexpected authz package stats: %v", got)
	}
	if got := pkgStats["data.http"]; got == nil || got.Evals != 2 || got.Successes != 2 {
		t.Fatalf("unexpected http package stats: %v", got)
	}

	if !p.ContainsRule("data.authz.allow") || p.ContainsRule("missing") {
		t.Fatal("ContainsRule mismatch")
	}

	if got := p.Summary(); got != "profile: 3 rules, 5 evals, 3 successes" {
		t.Fatalf("Summary: %q", got)
	}

	if got := p.Stat("data.authz.allow").String(); got != "evals=2 successes=1" {
		t.Fatalf("RuleStat.String: %q", got)
	}
	if got := p.Stat("data.authz.allow").SuccessRate(); got != 0.5 {
		t.Fatalf("RuleStat.SuccessRate: %v", got)
	}

	expStr := "Profile:\n" +
		"  data.authz.allow: evals=2 successes=1\n" +
		"  data.authz.deny: evals=1 successes=0\n" +
		"  data.http.allow: evals=2 successes=2\n"
	if got := p.String(); got != expStr {
		t.Fatalf("String:\nexpected:\n%q\ngot:\n%q", expStr, got)
	}
}

func TestEvalProfileMergeEqualDiff(t *testing.T) {
	a := newEvalProfile()
	a.recordEval("data.a.x")
	a.recordSuccess("data.a.x")
	a.recordEval("data.a.y")

	b := newEvalProfile()
	b.recordEval("data.a.x")
	b.recordEval("data.a.z")
	b.recordSuccess("data.a.z")

	merged := a.Merge(b)
	if got := merged.Stat("data.a.x"); got.Evals != 2 || got.Successes != 1 {
		t.Fatalf("merged x: %v", got)
	}
	if got := merged.Stat("data.a.y"); got.Evals != 1 || got.Successes != 0 {
		t.Fatalf("merged y: %v", got)
	}
	if got := merged.Stat("data.a.z"); got.Evals != 1 || got.Successes != 1 {
		t.Fatalf("merged z: %v", got)
	}

	// original sides unchanged
	if a.Merge(nil) != a {
		t.Fatal("Merge with nil other should return receiver")
	}

	if !a.Equal(a) {
		t.Fatal("expected Equal self")
	}
	if a.Equal(b) {
		t.Fatal("expected not Equal")
	}
	clone := newEvalProfile()
	clone.recordEval("data.a.x")
	clone.recordSuccess("data.a.x")
	clone.recordEval("data.a.y")
	if !a.Equal(clone) {
		t.Fatal("expected structural equality")
	}

	diff := a.Diff(b)
	if !diff.HasChanges() {
		t.Fatal("expected changes")
	}
	if _, ok := diff.Added["data.a.z"]; !ok {
		t.Fatal("expected z added")
	}
	if _, ok := diff.Removed["data.a.y"]; !ok {
		t.Fatal("expected y removed")
	}
	if d := diff.Changed["data.a.x"]; d == nil || d.EvalsDelta != 0 || d.SuccessesDelta != -1 {
		t.Fatalf("unexpected x delta: %+v", d)
	}

	// empty maps must be nil
	same := a.Diff(clone)
	if same.Added != nil || same.Removed != nil || same.Changed != nil {
		t.Fatalf("expected nil fields for equal profiles, got %+v", same)
	}
	if same.HasChanges() {
		t.Fatal("expected no changes")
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
		// Multiple definitions share the path; both are entered when indexing/early-exit allows.
		if stat.Evals < 1 {
			t.Fatal("expected at least one eval for allow definitions")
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
		if stat == nil || stat.Evals < 2 {
			t.Fatalf("expected both definitions entered, got %v", stat)
		}
		if stat.Successes < 1 {
			t.Fatalf("expected at least one success, got %v", stat)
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
