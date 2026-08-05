// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package rego

// EnableRuleProfile enables or disables rule evaluation profiling for r.
// When enabled and OPA is built with the "profile" build tag, evaluation
// results include a Profile summarizing rule entry and success counts.
// Without the "profile" build tag this option has no effect and Result.Profile
// remains nil.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		r.ruleProfile = yes
	}
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation. Without the "profile" build tag this option
// has no effect and Result.Profile remains nil.
func EvalRuleProfile(yes bool) EvalOption {
	return func(e *EvalContext) {
		e.ruleProfile = yes
	}
}
