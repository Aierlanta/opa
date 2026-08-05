// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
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
	if p.Equal(&EvalProfile{}) {
		t.Fatal("nil should not Equal non-nil")
	}
	if p.String() != "<nil>" {
		t.Fatalf("unexpected String: %q", p.String())
	}
	if p.Diff(&EvalProfile{}) != nil {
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

	p := EvalProfile{
		"data.authz.allow": {Evals: 4, Successes: 2},
		"data.authz.deny":  {Evals: 2, Successes: 0},
		"data.other.ok":    {Evals: 1, Successes: 1},
	}
	pp := &p

	if got := pp.Stat("data.authz.allow"); got == nil || got.Evals != 4 || got.Successes != 2 {
		t.Fatalf("unexpected Stat: %#v", got)
	}
	if pp.Stat("missing") != nil {
		t.Fatal("expected nil for missing rule")
	}

	paths := pp.RulePaths()
	if len(paths) != 3 || paths[0] != "data.authz.allow" || paths[1] != "data.authz.deny" || paths[2] != "data.other.ok" {
		t.Fatalf("unexpected RulePaths: %v", paths)
	}

	if pp.SuccessRate("data.authz.allow") != 0.5 {
		t.Fatalf("unexpected SuccessRate: %v", pp.SuccessRate("data.authz.allow"))
	}
	if pp.SuccessRate("missing") != 0 {
		t.Fatal("expected 0 for missing SuccessRate")
	}
	if pp.OverallSuccessRate() != float64(3)/float64(7) {
		t.Fatalf("unexpected OverallSuccessRate: %v", pp.OverallSuccessRate())
	}

	hot := pp.HotRules(2)
	if len(hot) != 2 || hot[0] != "data.authz.allow" || hot[1] != "data.authz.deny" {
		t.Fatalf("unexpected HotRules: %v", hot)
	}
	if pp.HotRules(10) != nil {
		t.Fatal("expected nil HotRules when none qualify")
	}

	failed := pp.FailedRules()
	if len(failed) != 1 || failed[0] != "data.authz.deny" {
		t.Fatalf("unexpected FailedRules: %v", failed)
	}

	succeeded := pp.SucceededRules()
	if len(succeeded) != 2 || succeeded[0] != "data.authz.allow" || succeeded[1] != "data.other.ok" {
		t.Fatalf("unexpected SucceededRules: %v", succeeded)
	}

	pkgs := pp.Packages()
	if len(pkgs) != 2 || pkgs[0] != "data.authz" || pkgs[1] != "data.other" {
		t.Fatalf("unexpected Packages: %v", pkgs)
	}

	filtered := pp.FilterByPackage("data.authz")
	if filtered == nil || len(*filtered) != 2 {
		t.Fatalf("unexpected FilterByPackage: %#v", filtered)
	}
	if filtered.Stat("data.authz.allow") == pp.Stat("data.authz.allow") {
		t.Fatal("FilterByPackage should deep-copy stats")
	}
	filtered.Stat("data.authz.allow").Evals = 99
	if pp.Stat("data.authz.allow").Evals != 4 {
		t.Fatal("mutating filtered profile should not affect original")
	}

	pkgStats := pp.PackageStats()
	if pkgStats["data.authz"].Evals != 6 || pkgStats["data.authz"].Successes != 2 {
		t.Fatalf("unexpected PackageStats authz: %#v", pkgStats["data.authz"])
	}
	if pkgStats["data.other"].Evals != 1 || pkgStats["data.other"].Successes != 1 {
		t.Fatalf("unexpected PackageStats other: %#v", pkgStats["data.other"])
	}

	if !pp.ContainsRule("data.authz.allow") || pp.ContainsRule("missing") {
		t.Fatal("unexpected ContainsRule")
	}

	if pp.Summary() != "profile: 3 rules, 7 evals, 3 successes" {
		t.Fatalf("unexpected Summary: %q", pp.Summary())
	}

	str := pp.String()
	if !strings.HasPrefix(str, "Profile:\n") {
		t.Fatalf("unexpected String prefix: %q", str)
	}
	if !strings.Contains(str, "  data.authz.allow: evals=4 successes=2\n") {
		t.Fatalf("unexpected String contents: %q", str)
	}

	stat := pp.Stat("data.authz.allow")
	if stat.SuccessRate() != 0.5 {
		t.Fatalf("unexpected RuleStat.SuccessRate: %v", stat.SuccessRate())
	}
	if stat.String() != "evals=4 successes=2" {
		t.Fatalf("unexpected RuleStat.String: %q", stat.String())
	}
}

func TestEvalProfileMergeDiffEqual(t *testing.T) {
	t.Parallel()

	a := &EvalProfile{
		"data.a.r": {Evals: 1, Successes: 1},
		"data.a.s": {Evals: 2, Successes: 0},
	}
	b := &EvalProfile{
		"data.a.r": {Evals: 3, Successes: 2},
		"data.a.t": {Evals: 1, Successes: 1},
	}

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
	if diff.Added != nil && len(diff.Added) == 0 {
		t.Fatal("Added should be nil when empty, not empty map")
	}

	same := &EvalProfile{
		"data.a.r": {Evals: 1, Successes: 1},
		"data.a.s": {Evals: 2, Successes: 0},
	}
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

func TestRuleEvaluationProfiling(t *testing.T) {
	t.Parallel()

	module := `package authz

allow if {
	input.user == "alice"
}

allow if {
	input.admin == true
}

deny if {
	input.user == "bob"
}
`

	r := New(
		Query("data.authz.allow"),
		Module("authz.rego", module),
		EnableRuleProfile(true),
		Input(map[string]any{"user": "alice"}),
	)

	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
	if rs[0].Profile == nil {
		t.Fatal("expected non-nil Profile")
	}

	p := rs[0].Profile
	allow := p.Stat("data.authz.allow")
	if allow == nil {
		t.Fatalf("missing allow stats; paths=%v", p.RulePaths())
	}
	// Both allow definitions are entered; first succeeds, second fails for this input.
	if allow.Evals < 1 {
		t.Fatalf("expected allow evals >= 1, got %#v", allow)
	}
	if allow.Successes < 1 {
		t.Fatalf("expected allow successes >= 1, got %#v", allow)
	}
	if !p.ContainsRule("data.authz.allow") {
		t.Fatal("expected allow to be tracked")
	}

	// deny should not be entered for this query
	if p.ContainsRule("data.authz.deny") {
		t.Fatal("did not expect deny to be evaluated")
	}
}

func TestRuleEvaluationProfilingDisabled(t *testing.T) {
	t.Parallel()

	r := New(
		Query("data.authz.allow"),
		Module("authz.rego", `package authz
allow if { true }
`),
		Input(map[string]any{}),
	)

	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
	if rs[0].Profile != nil {
		t.Fatal("expected nil Profile when profiling is disabled")
	}
}

func TestRuleEvaluationProfilingFailedRules(t *testing.T) {
	t.Parallel()

	r := New(
		Query("data.test.p"),
		Module("test.rego", `package test
p if { false }
q if { true }
`),
		EnableRuleProfile(true),
	)

	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// p is undefined, so ResultSet may be empty/nil
	if len(rs) > 0 && rs[0].Profile != nil {
		p := rs[0].Profile
		failed := p.FailedRules()
		if len(failed) == 0 || failed[0] != "data.test.p" {
			t.Fatalf("unexpected FailedRules: %v profile=%v", failed, p)
		}
	}

	// Query q with profiling via Eval option on prepared query
	r2 := New(
		Query("data.test.q"),
		Module("test.rego", `package test
p if { false }
q if { true }
`),
	)
	pq, err := r2.PrepareForEval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rs2, err := pq.Eval(t.Context(), EvalRuleProfile(true))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs2) != 1 || rs2[0].Profile == nil {
		t.Fatalf("expected profiled result, got %#v", rs2)
	}
	if !rs2[0].Profile.ContainsRule("data.test.q") {
		t.Fatalf("expected q tracked: %v", rs2[0].Profile)
	}
	if rs2[0].Profile.Stat("data.test.q").Successes < 1 {
		t.Fatalf("expected q success: %#v", rs2[0].Profile.Stat("data.test.q"))
	}
}

func TestRuleEvaluationProfilingMultipleDefinitions(t *testing.T) {
	t.Parallel()

	r := New(
		Query("data.test.p"),
		Module("test.rego", `package test
p if { false }
p if { false }
p if { true }
`),
		EnableRuleProfile(true),
	)

	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Profile == nil {
		t.Fatalf("expected profiled result: %#v", rs)
	}
	stat := rs[0].Profile.Stat("data.test.p")
	if stat == nil {
		t.Fatal("missing p stats")
	}
	// Each definition is entered once.
	if stat.Evals != 3 {
		t.Fatalf("expected 3 evals (one per definition), got %#v", stat)
	}
	if stat.Successes != 1 {
		t.Fatalf("expected 1 success, got %#v", stat)
	}
}
