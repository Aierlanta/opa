// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

// EnableRuleProfile is a no-op unless OPA is built with the "profile" build tag.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		_ = yes
		r.ruleProfile = false
	}
}

// EvalRuleProfile is a no-op unless OPA is built with the "profile" build tag.
func EvalRuleProfile(yes bool) EvalOption {
	return func(e *EvalContext) {
		_ = yes
		e.ruleProfileEnabled = false
	}
}

func setupRuleProfile(*EvalContext) {}

func attachRuleProfile(rs ResultSet, _ *EvalContext) ResultSet {
	return rs
}
