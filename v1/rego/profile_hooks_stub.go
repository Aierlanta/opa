// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

import "github.com/open-policy-agent/opa/v1/topdown"

func appendRuleProfileEvalOpt(opts []EvalOption, _ *Rego) []EvalOption {
	return opts
}

func installRuleProfiler(q *topdown.Query, ectx *EvalContext) *topdown.Query {
	if ectx != nil {
		// Keep the EvalContext field referenced in non-profile builds.
		ectx.ruleProfiler = nil
	}
	return q
}

func attachEvalProfiles(rs ResultSet, ectx *EvalContext) ResultSet {
	if ectx != nil && ectx.ruleProfiler != nil {
		return rs
	}
	return rs
}
