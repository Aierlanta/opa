// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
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
	other := &EvalProfile{stats: map[string]*RuleStat{"data.x.y": {Evals: 1}}}
	if p.Merge(other) != other {
		t.Fatal("expected Merge to return non-nil side")
	}
	if p.PackageStats() != nil {
		t.Fatal("expected nil PackageStats")
	}
	if p.ContainsRule("data.x") {
		t.Fatal("expected ContainsRule false")
	}
	if got := p.Summary(); got != "profile: disabled" {
		t.Fatalf("Summary: got %q", got)
	}
	if !p.Equal(nil) {
		t.Fatal("nil Equal nil")
	}
	if p.Equal(other) {
		t.Fatal("nil should not Equal non-nil")
	}
	if got := p.String(); got != "<nil>" {
		t.Fatalf("String: got %q", got)
	}
	if p.Diff(other) != nil {
		t.Fatal("nil Diff receiver should return nil")
	}
}

func TestRuleStatNilReceiver(t *testing.T) {
	t.Parallel()
	var s *RuleStat
	if s.SuccessRate() != 0 {
		t.Fatal("expected 0")
	}
	if got := s.String(); got != "<nil>" {
		t.Fatalf("got %q", got)
	}
}

func TestProfileDiffNilReceiver(t *testing.T) {
	t.Parallel()
	var d *ProfileDiff
	if d.HasChanges() {
		t.Fatal("expected false")
	}
}

func TestEvalProfileMethods(t *testing.T) {
	t.Parallel()
	p := &EvalProfile{stats: map[string]*RuleStat{
		"data.authz.allow": {Evals: 4, Successes: 2},
		"data.authz.deny":  {Evals: 3, Successes: 0},
		"data.other.ok":    {Evals: 1, Successes: 1},
	}}

	if s := p.Stat("data.authz.allow"); s == nil || s.Evals != 4 || s.Successes != 2 {
		t.Fatalf("Stat: %#v", s)
	}
	if p.Stat("missing") != nil {
		t.Fatal("expected nil for missing")
	}

	paths := p.RulePaths()
	if len(paths) != 3 || paths[0] != "data.authz.allow" || paths[1] != "data.authz.deny" || paths[2] != "data.other.ok" {
		t.Fatalf("RulePaths: %v", paths)
	}

	if got := p.SuccessRate("data.authz.allow"); got != 0.5 {
		t.Fatalf("SuccessRate: %v", got)
	}
	if got := p.SuccessRate("missing"); got != 0 {
		t.Fatalf("SuccessRate missing: %v", got)
	}
	if got := p.OverallSuccessRate(); got != 3.0/8.0 {
		t.Fatalf("OverallSuccessRate: %v", got)
	}

	hot := p.HotRules(3)
	if len(hot) != 2 || hot[0] != "data.authz.allow" || hot[1] != "data.authz.deny" {
		t.Fatalf("HotRules: %v", hot)
	}
	if p.HotRules(100) != nil {
		t.Fatal("expected nil HotRules")
	}

	failed := p.FailedRules()
	if len(failed) != 1 || failed[0] != "data.authz.deny" {
		t.Fatalf("FailedRules: %v", failed)
	}
	succeeded := p.SucceededRules()
	if len(succeeded) != 2 || succeeded[0] != "data.authz.allow" || succeeded[1] != "data.other.ok" {
		t.Fatalf("SucceededRules: %v", succeeded)
	}

	pkgs := p.Packages()
	if len(pkgs) != 2 || pkgs[0] != "data.authz" || pkgs[1] != "data.other" {
		t.Fatalf("Packages: %v", pkgs)
	}

	filtered := p.FilterByPackage("data.authz")
	if !filtered.ContainsRule("data.authz.allow") || filtered.ContainsRule("data.other.ok") {
		t.Fatalf("FilterByPackage: %v", filtered.RulePaths())
	}
	if filtered.Stat("data.authz.allow") == p.Stat("data.authz.allow") {
		t.Fatal("FilterByPackage should deep-copy stats")
	}

	ps := p.PackageStats()
	if ps["data.authz"].Evals != 7 || ps["data.authz"].Successes != 2 {
		t.Fatalf("PackageStats authz: %#v", ps["data.authz"])
	}

	if got := p.Summary(); got != "profile: 3 rules, 8 evals, 3 successes" {
		t.Fatalf("Summary: %q", got)
	}

	if got := p.Stat("data.authz.allow").String(); got != "evals=4 successes=2" {
		t.Fatalf("RuleStat.String: %q", got)
	}
	if got := p.Stat("data.authz.allow").SuccessRate(); got != 0.5 {
		t.Fatalf("RuleStat.SuccessRate: %v", got)
	}

	str := p.String()
	exp := "Profile:\n  data.authz.allow: evals=4 successes=2\n  data.authz.deny: evals=3 successes=0\n  data.other.ok: evals=1 successes=1\n"
	if str != exp {
		t.Fatalf("String:\n got %q\nwant %q", str, exp)
	}
}

func TestEvalProfileMergeEqualDiff(t *testing.T) {
	t.Parallel()
	a := &EvalProfile{stats: map[string]*RuleStat{
		"data.a.x": {Evals: 2, Successes: 1},
		"data.a.y": {Evals: 1, Successes: 0},
	}}
	b := &EvalProfile{stats: map[string]*RuleStat{
		"data.a.x": {Evals: 3, Successes: 2},
		"data.a.z": {Evals: 5, Successes: 5},
	}}

	merged := a.Merge(b)
	if merged.Stat("data.a.x").Evals != 5 || merged.Stat("data.a.x").Successes != 3 {
		t.Fatalf("merged x: %#v", merged.Stat("data.a.x"))
	}
	if merged.Stat("data.a.y").Evals != 1 || merged.Stat("data.a.z").Evals != 5 {
		t.Fatalf("merged paths: %v", merged.RulePaths())
	}
	if a.Merge(nil) != a {
		t.Fatal("Merge nil other")
	}

	clone := &EvalProfile{stats: map[string]*RuleStat{
		"data.a.x": {Evals: 2, Successes: 1},
		"data.a.y": {Evals: 1, Successes: 0},
	}}
	if !a.Equal(clone) {
		t.Fatal("expected Equal")
	}
	if a.Equal(b) {
		t.Fatal("expected not Equal")
	}

	diff := a.Diff(b)
	if !diff.HasChanges() {
		t.Fatal("expected changes")
	}
	if diff.Added == nil || diff.Added["data.a.z"] == nil || diff.Added["data.a.z"].Evals != 5 {
		t.Fatalf("Added: %#v", diff.Added)
	}
	if diff.Removed == nil || diff.Removed["data.a.y"] == nil {
		t.Fatalf("Removed: %#v", diff.Removed)
	}
	if diff.Changed == nil || diff.Changed["data.a.x"] == nil {
		t.Fatalf("Changed: %#v", diff.Changed)
	}
	if d := diff.Changed["data.a.x"]; d.EvalsDelta != 1 || d.SuccessesDelta != 1 {
		t.Fatalf("delta: %#v", d)
	}
	// empty fields must be nil on a no-op diff
	same := a.Diff(clone)
	if same.Added != nil || same.Removed != nil || same.Changed != nil {
		t.Fatalf("no-op diff should have nil fields: %#v", same)
	}
	if same.HasChanges() {
		t.Fatal("no-op should not HasChanges")
	}
}

func TestRuleEvalProfiling(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	module := `package authz
import rego.v1

allow if {
	input.user == "alice"
}

deny if {
	false
}

check if {
	allow
}
`
	r := New(
		Query("data.authz.check"),
		Module("authz.rego", module),
		Input(map[string]any{"user": "alice"}),
		EnableRuleProfile(true),
	)
	rs, err := r.Eval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
	p := rs[0].Profile
	if p == nil {
		t.Fatal("expected non-nil Profile")
	}
	if !p.ContainsRule("data.authz.allow") || !p.ContainsRule("data.authz.check") {
		t.Fatalf("paths: %v", p.RulePaths())
	}
	if p.Stat("data.authz.allow").Evals < 1 || p.Stat("data.authz.allow").Successes < 1 {
		t.Fatalf("allow: %#v", p.Stat("data.authz.allow"))
	}
	if p.Stat("data.authz.check").Successes < 1 {
		t.Fatalf("check: %#v", p.Stat("data.authz.check"))
	}
	// deny is not entered when evaluating check -> allow
}

func TestRuleEvalProfilingDisabled(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	rs, err := New(
		Query("data.authz.allow"),
		Module("authz.rego", `package authz
import rego.v1
allow if { true }
`),
	).Eval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
	if rs[0].Profile != nil {
		t.Fatal("Profile must be nil when profiling is disabled")
	}
}

func TestRuleEvalProfilingFailedRules(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	rs, err := New(
		Query("data.test.ok; not data.test.failing"),
		Module("test.rego", `package test
import rego.v1
ok if { true }
failing if { false }
`),
		EnableRuleProfile(true),
	).Eval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
	p := rs[0].Profile
	if p == nil {
		t.Fatal("expected profile")
	}
	if !p.ContainsRule("data.test.failing") {
		t.Fatalf("failing rule missing: %v", p.RulePaths())
	}
	fs := p.Stat("data.test.failing")
	if fs.Evals < 1 || fs.Successes != 0 {
		t.Fatalf("failing stats: %#v", fs)
	}
	failed := p.FailedRules()
	found := false
	for _, path := range failed {
		if path == "data.test.failing" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("FailedRules: %v", failed)
	}
}

func TestRuleEvalProfilingMultipleDefinitions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	rs, err := New(
		Query("data.test.p"),
		Module("test.rego", `package test
import rego.v1
p if { input.x == 1 }
p if { input.x == 2 }
p if { false }
`),
		Input(map[string]any{"x": 1}),
		EnableRuleProfile(true),
	).Eval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Profile == nil {
		t.Fatalf("expected profiled result: %#v", rs)
	}
	s := rs[0].Profile.Stat("data.test.p")
	if s == nil {
		t.Fatal("missing data.test.p")
	}
	// Each definition entered during evaluation is counted. With early exit,
	// only definitions tried until the first success are entered; the false
	// rule may or may not be reached depending on indexing order. At least
	// one eval and one success are required; when multiple definitions are
	// tried, evals increase accordingly.
	if s.Evals < 1 || s.Successes < 1 {
		t.Fatalf("stats: %#v", s)
	}

	// Disable early exit so every definition is entered.
	pq, err := New(
		Query("data.test.p"),
		Module("test.rego", `package test
import rego.v1
p if { false }
p if { false }
p if { true }
`),
		EnableRuleProfile(true),
	).PrepareForEval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rs, err = pq.Eval(ctx, EvalRuleProfile(true), EvalEarlyExit(false))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Profile == nil {
		t.Fatalf("expected profiled result: %#v", rs)
	}
	s = rs[0].Profile.Stat("data.test.p")
	if s == nil || s.Evals < 3 {
		t.Fatalf("expected at least 3 evals for 3 definitions, got %#v", s)
	}
	if s.Successes < 1 {
		t.Fatalf("expected success: %#v", s)
	}
}

func TestRuleEvalProfilingEvalOption(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pq, err := New(
		Query("data.test.allow"),
		Module("test.rego", `package test
import rego.v1
allow if { true }
`),
	).PrepareForEval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := pq.Eval(ctx, EvalRuleProfile(true))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Profile == nil || !rs[0].Profile.ContainsRule("data.test.allow") {
		t.Fatalf("expected profile via EvalOption: %#v", rs)
	}
}
