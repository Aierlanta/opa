// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

import "github.com/open-policy-agent/opa/v1/topdown"

func appendRuleProfileEvalOpt(opts []EvalOption, _ *Rego) []EvalOption {
	return opts
}

func installRuleProfiler(q *topdown.Query, _ *EvalContext) *topdown.Query {
	return q
}

func attachEvalProfiles(rs ResultSet, _ *EvalContext) ResultSet {
	return rs
}
