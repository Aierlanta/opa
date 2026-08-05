// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import "github.com/open-policy-agent/opa/v1/topdown"

func appendRuleProfileEvalOpt(opts []EvalOption, r *Rego) []EvalOption {
	return append(opts, EvalRuleProfile(r.ruleProfile))
}

func installRuleProfiler(q *topdown.Query, ectx *EvalContext) *topdown.Query {
	if ectx == nil || !ectx.ruleProfileEnabled {
		return q
	}
	tracer := newRuleProfileTracer()
	ectx.ruleProfiler = tracer
	return q.WithQueryTracer(tracer)
}

func attachEvalProfiles(rs ResultSet, ectx *EvalContext) ResultSet {
	if ectx == nil || ectx.ruleProfiler == nil {
		return rs
	}
	tracer, ok := ectx.ruleProfiler.(*ruleProfileTracer)
	if !ok || tracer == nil || tracer.profile == nil {
		return rs
	}
	if len(rs) == 0 {
		// Undefined query results still carry profiling data when enabled.
		return ResultSet{Result{Profile: tracer.profile}}
	}
	for i := range rs {
		rs[i].Profile = tracer.profile
	}
	return rs
}
