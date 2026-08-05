// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package rego

import (
	"slices"
	"testing"
)

func TestEvalProfileNilReceivers(t *testing.T) {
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
	if p.PackageStats() != nil {
		t.Fatal("expected nil PackageStats")
	}
	if p.ContainsRule("data.x") {
		t.Fatal("expected ContainsRule false")
	}
	if p.Summary() != "profile: disabled" {
		t.Fatalf("unexpected Summary: %s", p.Summary())
	}
	if !p.Equal(nil) {
		t.Fatal("expected two nils Equal")
	}
	if p.Equal(&EvalProfile{}) {
		t.Fatal("nil should not Equal non-nil")
	}
	if p.String() != "<nil>" {
		t.Fatalf("unexpected String: %s", p.String())
	}
	if p.Diff(&EvalProfile{}) != nil {
		t.Fatal("expected nil Diff from nil receiver")
	}
	if p.Merge(nil) != nil {
		t.Fatal("expected nil Merge of two nils")
	}
	other := &EvalProfile{"data.x": &RuleStat{Evals: 1}}
	if p.Merge(other) != other {
		t.Fatal("expected Merge to return non-nil side")
	}

	var d *ProfileDiff
	if d.HasChanges() {
		t.Fatal("expected HasChanges false on nil")
	}

	var s *RuleStat
	if s.SuccessRate() != 0 {
		t.Fatal("expected 0 SuccessRate on nil RuleStat")
	}
	if s.String() != "<nil>" {
		t.Fatalf("unexpected RuleStat String: %s", s.String())
	}
}

func TestEvalProfileMethods(t *testing.T) {
	t.Parallel()

	p := &EvalProfile{
		"data.authz.allow":  &RuleStat{Evals: 2, Successes: 1},
		"data.authz.deny":   &RuleStat{Evals: 3, Successes: 0},
		"data.other.check":  &RuleStat{Evals: 1, Successes: 1},
		"data.authz.helper": &RuleStat{Evals: 5, Successes: 5},
	}

	if got := p.Stat("data.authz.allow"); got == nil || got.Evals != 2 || got.Successes != 1 {
		t.Fatalf("unexpected Stat: %#v", got)
	}
	if p.Stat("missing") != nil {
		t.Fatal("expected nil for missing rule")
	}

	if exp, act := []string{"data.authz.allow", "data.authz.deny", "data.authz.helper", "data.other.check"}, p.RulePaths(); !slices.Equal(exp, act) {
		t.Fatalf("RulePaths: expected %v, got %v", exp, act)
	}

	if got := p.SuccessRate("data.authz.allow"); got != 0.5 {
		t.Fatalf("SuccessRate: expected 0.5, got %v", got)
	}
	if got := p.SuccessRate("missing"); got != 0 {
		t.Fatalf("SuccessRate missing: expected 0, got %v", got)
	}

	// 7 successes / 11 evals
	if got := p.OverallSuccessRate(); got != 7.0/11.0 {
		t.Fatalf("OverallSuccessRate: expected %v, got %v", 7.0/11.0, got)
	}

	if exp, act := []string{"data.authz.deny", "data.authz.helper"}, p.HotRules(3); !slices.Equal(exp, act) {
		t.Fatalf("HotRules: expected %v, got %v", exp, act)
	}
	if p.HotRules(100) != nil {
		t.Fatal("expected nil HotRules when none qualify")
	}

	if exp, act := []string{"data.authz.deny"}, p.FailedRules(); !slices.Equal(exp, act) {
		t.Fatalf("FailedRules: expected %v, got %v", exp, act)
	}
	if exp, act := []string{"data.authz.allow", "data.authz.helper", "data.other.check"}, p.SucceededRules(); !slices.Equal(exp, act) {
		t.Fatalf("SucceededRules: expected %v, got %v", exp, act)
	}

	if exp, act := []string{"data.authz", "data.other"}, p.Packages(); !slices.Equal(exp, act) {
		t.Fatalf("Packages: expected %v, got %v", exp, act)
	}

	filtered := p.FilterByPackage("data.authz")
	if !filtered.ContainsRule("data.authz.allow") || filtered.ContainsRule("data.other.check") {
		t.Fatalf("unexpected FilterByPackage: %#v", *filtered)
	}
	// deep copy
	(*filtered)["data.authz.allow"].Evals = 99
	if (*p)["data.authz.allow"].Evals != 2 {
		t.Fatal("FilterByPackage should deep-copy stats")
	}

	pkgStats := p.PackageStats()
	if got := pkgStats["data.authz"]; got == nil || got.Evals != 10 || got.Successes != 6 {
		t.Fatalf("PackageStats data.authz: %#v", got)
	}
	if got := pkgStats["data.other"]; got == nil || got.Evals != 1 || got.Successes != 1 {
		t.Fatalf("PackageStats data.other: %#v", got)
	}

	if p.Summary() != "profile: 4 rules, 11 evals, 7 successes" {
		t.Fatalf("unexpected Summary: %s", p.Summary())
	}

	stat := p.Stat("data.authz.allow")
	if got := stat.SuccessRate(); got != 0.5 {
		t.Fatalf("RuleStat.SuccessRate: expected 0.5, got %v", got)
	}
	if got := stat.String(); got != "evals=2 successes=1" {
		t.Fatalf("RuleStat.String: %s", got)
	}
	if (&RuleStat{}).SuccessRate() != 0 {
		t.Fatal("zero-eval RuleStat SuccessRate should be 0")
	}

	expStr := "Profile:\n" +
		"  data.authz.allow: evals=2 successes=1\n" +
		"  data.authz.deny: evals=3 successes=0\n" +
		"  data.authz.helper: evals=5 successes=5\n" +
		"  data.other.check: evals=1 successes=1\n"
	if got := p.String(); got != expStr {
		t.Fatalf("String:\nexpected:\n%q\ngot:\n%q", expStr, got)
	}
}

func TestEvalProfileMergeEqualDiff(t *testing.T) {
	t.Parallel()

	a := &EvalProfile{
		"data.a.x": &RuleStat{Evals: 1, Successes: 1},
		"data.a.y": &RuleStat{Evals: 2, Successes: 0},
	}
	b := &EvalProfile{
		"data.a.x": &RuleStat{Evals: 3, Successes: 2},
		"data.a.z": &RuleStat{Evals: 4, Successes: 4},
	}

	merged := a.Merge(b)
	if got := merged.Stat("data.a.x"); got.Evals != 4 || got.Successes != 3 {
		t.Fatalf("merged x: %#v", got)
	}
	if got := merged.Stat("data.a.y"); got.Evals != 2 || got.Successes != 0 {
		t.Fatalf("merged y: %#v", got)
	}
	if got := merged.Stat("data.a.z"); got.Evals != 4 || got.Successes != 4 {
		t.Fatalf("merged z: %#v", got)
	}
	// originals unchanged
	if (*a)["data.a.x"].Evals != 1 {
		t.Fatal("Merge should not mutate receiver")
	}

	if !a.Equal(a) {
		t.Fatal("profile should Equal itself")
	}
	if a.Equal(b) {
		t.Fatal("different profiles should not Equal")
	}
	if a.Merge(nil) != a {
		t.Fatal("Merge(nil) should return receiver")
	}

	diff := a.Diff(b)
	if !diff.HasChanges() {
		t.Fatal("expected HasChanges")
	}
	if diff.Added == nil || diff.Added["data.a.z"] == nil || diff.Added["data.a.z"].Evals != 4 {
		t.Fatalf("unexpected Added: %#v", diff.Added)
	}
	if diff.Removed == nil || diff.Removed["data.a.y"] == nil || diff.Removed["data.a.y"].Evals != 2 {
		t.Fatalf("unexpected Removed: %#v", diff.Removed)
	}
	if diff.Changed == nil || diff.Changed["data.a.x"] == nil {
		t.Fatalf("unexpected Changed: %#v", diff.Changed)
	}
	if d := diff.Changed["data.a.x"]; d.EvalsDelta != 2 || d.SuccessesDelta != 1 {
		t.Fatalf("unexpected delta: %#v", d)
	}

	same := a.Diff(a)
	if same.HasChanges() {
		t.Fatal("diff with self should have no changes")
	}
	if same.Added != nil || same.Removed != nil || same.Changed != nil {
		t.Fatalf("empty diff fields should be nil: %#v", same)
	}

	onlyRemoved := a.Diff(nil)
	if onlyRemoved.Removed == nil || len(onlyRemoved.Removed) != 2 {
		t.Fatalf("Diff(nil) should remove all: %#v", onlyRemoved)
	}
	if onlyRemoved.Added != nil || onlyRemoved.Changed != nil {
		t.Fatalf("Diff(nil) should only set Removed: %#v", onlyRemoved)
	}
}

func emptyEvalProfile() *EvalProfile {
	p := EvalProfile{}
	return &p
}

func TestEmptyEvalProfileHelpers(t *testing.T) {
	t.Parallel()

	p := emptyEvalProfile()
	if p.RulePaths() != nil {
		t.Fatal("empty RulePaths should be nil")
	}
	if p.Summary() != "profile: 0 rules, 0 evals, 0 successes" {
		t.Fatalf("unexpected empty Summary: %s", p.Summary())
	}
	if p.String() != "Profile:\n" {
		t.Fatalf("unexpected empty String: %q", p.String())
	}
}

func TestEnableRuleProfileWithoutCollection(t *testing.T) {
	t.Parallel()

	// Without the "profile" build tag, EnableRuleProfile is accepted but does
	// not collect. With the tag, this still verifies a successful eval path.
	r := New(
		Query("data.test.q"),
		Module("test.rego", "package test\nq if true"),
		EnableRuleProfile(true),
	)
	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("expected 1 result, got %d", len(rs))
	}
}
