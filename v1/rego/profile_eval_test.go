// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego_test

import (
	"slices"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

func TestRuleProfileEval(t *testing.T) {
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

helper if {
	true
}

allow if {
	helper
	input.via_helper == true
}
`

	r := rego.New(
		rego.Query("data.authz.allow"),
		rego.Module("authz.rego", module),
		rego.Input(map[string]any{"user": "alice"}),
		rego.EnableRuleProfile(true),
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
		t.Fatal("expected data.authz.allow in profile")
	}
	// First matching complete-doc definition succeeds; remaining rules are not entered.
	if allow.Evals != 1 || allow.Successes != 1 {
		t.Fatalf("expected 1 eval and 1 success for first matching allow, got %#v", allow)
	}
	if !p.ContainsRule("data.authz.allow") {
		t.Fatal("ContainsRule allow")
	}
	if !slices.Contains(p.SucceededRules(), "data.authz.allow") {
		t.Fatal("allow should be in SucceededRules")
	}
}

func TestRuleProfileIncludesFailures(t *testing.T) {
	t.Parallel()

	module := `package test

p if {
	false
}

q if {
	true
}
`

	r := rego.New(
		rego.Query("data.test.q"),
		rego.Module("test.rego", module),
		rego.EnableRuleProfile(true),
	)

	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Profile == nil {
		t.Fatal("expected profile")
	}

	// q succeeds; p is not entered because the query does not reference it.
	if !rs[0].Profile.ContainsRule("data.test.q") {
		t.Fatal("expected q tracked")
	}

	// Force evaluation of a failing rule via a query that still yields a result.
	r2 := rego.New(
		rego.Query("data.test"),
		rego.Module("test.rego", module),
		rego.EnableRuleProfile(true),
	)
	rs2, err := r2.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := rs2[0].Profile
	if p == nil {
		t.Fatal("expected profile")
	}
	fail := p.Stat("data.test.p")
	if fail == nil || fail.Evals == 0 {
		t.Fatalf("expected failing rule to be entered: %#v", fail)
	}
	if fail.Successes != 0 {
		t.Fatalf("expected zero successes for failing rule: %#v", fail)
	}
	if !slices.Contains(p.FailedRules(), "data.test.p") {
		t.Fatal("expected p in FailedRules")
	}
	ok := p.Stat("data.test.q")
	if ok == nil || ok.Successes == 0 {
		t.Fatalf("expected q success: %#v", ok)
	}
}

func TestRuleProfileDisabledNil(t *testing.T) {
	t.Parallel()

	r := rego.New(
		rego.Query("data.test.q"),
		rego.Module("test.rego", `package test
q if true`),
	)
	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Profile != nil {
		t.Fatal("Profile must be nil when profiling is disabled")
	}
}

func TestRuleProfilePreparedEvalOption(t *testing.T) {
	t.Parallel()

	r := rego.New(
		rego.Query("data.test.q"),
		rego.Module("test.rego", `package test
q if true
r if false`),
	)
	pq, err := r.PrepareForEval(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	rs, err := pq.Eval(t.Context(), rego.EvalRuleProfile(true))
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Profile == nil {
		t.Fatal("expected profile from EvalRuleProfile")
	}
	if !rs[0].Profile.ContainsRule("data.test.q") {
		t.Fatal("expected q tracked")
	}

	rs2, err := pq.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rs2[0].Profile != nil {
		t.Fatal("expected nil profile when EvalRuleProfile not set")
	}
}

func TestRuleProfileUndefinedQuery(t *testing.T) {
	t.Parallel()

	r := rego.New(
		rego.Query("data.test.missing"),
		rego.Module("test.rego", `package test
p if false`),
		rego.EnableRuleProfile(true),
	)
	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Profile == nil {
		t.Fatalf("expected profile-only result for undefined query, got %#v", rs)
	}
}

func TestRuleProfileMultiDefinitionCounts(t *testing.T) {
	t.Parallel()

	module := `package test

p if { false }
p if { false }
p if { true }
`

	r := rego.New(
		rego.Query("data.test.p"),
		rego.Module("test.rego", module),
		rego.EnableRuleProfile(true),
	)
	rs, err := r.Eval(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stat := rs[0].Profile.Stat("data.test.p")
	if stat == nil {
		t.Fatal("expected stats for p")
	}
	if stat.Evals != 3 {
		t.Fatalf("expected 3 evals (one per definition), got %#v", stat)
	}
	if stat.Successes != 1 {
		t.Fatalf("expected 1 success, got %#v", stat)
	}
}
