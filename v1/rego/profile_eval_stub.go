// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

// attachRuleProfiler is a no-op when the "profile" build tag is not set.
func attachRuleProfiler(*EvalContext) func() *EvalProfile {
	return func() *EvalProfile { return nil }
}

// applyEvalProfile is a no-op when the "profile" build tag is not set.
func applyEvalProfile(rs ResultSet, _ *EvalProfile) ResultSet {
	return rs
}
