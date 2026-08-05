// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import v1 "github.com/open-policy-agent/opa/v1/rego"

// EvalProfile maps each fully qualified rule path to evaluation statistics.
type EvalProfile = v1.EvalProfile

// RuleStat holds evaluation counts for a single rule path.
type RuleStat = v1.RuleStat

// ProfileDiff describes the difference between two EvalProfile values.
type ProfileDiff = v1.ProfileDiff

// RuleStatDelta holds the per-field deltas between two RuleStat values.
type RuleStatDelta = v1.RuleStatDelta

// EnableRuleProfile enables or disables rule evaluation profiling on a Rego
// object. Profiling is opt-in and disabled by default.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return v1.EnableRuleProfile(yes)
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation.
func EvalRuleProfile(yes bool) EvalOption {
	return v1.EvalRuleProfile(yes)
}
