// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	v1 "github.com/open-policy-agent/opa/v1/rego"
)

// EvalProfile maps fully qualified rule paths to per-rule evaluation statistics.
type EvalProfile = v1.EvalProfile

// RuleStat holds evaluation counts for a single rule path.
type RuleStat = v1.RuleStat

// ProfileDiff describes the difference between two evaluation profiles.
type ProfileDiff = v1.ProfileDiff

// RuleStatDelta holds the numeric deltas between two RuleStat values.
type RuleStatDelta = v1.RuleStatDelta

// EnableRuleProfile enables or disables rule evaluation profiling when the
// Rego object is constructed.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return v1.EnableRuleProfile(yes)
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation.
func EvalRuleProfile(enabled bool) EvalOption {
	return v1.EvalRuleProfile(enabled)
}
