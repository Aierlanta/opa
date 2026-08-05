// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// ruleProfiler accumulates rule evaluation statistics via the query tracer.
type ruleProfiler struct {
	profile EvalProfile
}

func newRuleProfiler() *ruleProfiler {
	return &ruleProfiler{
		profile: EvalProfile{},
	}
}

func (*ruleProfiler) Enabled() bool {
	return true
}

func (*ruleProfiler) Config() topdown.TraceConfig {
	return topdown.TraceConfig{
		PlugLocalVars: false,
	}
}

func (p *ruleProfiler) TraceEvent(event topdown.Event) {
	rule, ok := event.Node.(*ast.Rule)
	if !ok || rule == nil || rule.Module == nil {
		return
	}

	// Use Ref().GroundPrefix() for a stable fully-qualified document path.
	path := rule.Ref().GroundPrefix().String()
	stat, ok := p.profile[path]
	if !ok {
		stat = &RuleStat{}
		p.profile[path] = stat
	}

	switch event.Op {
	case topdown.EnterOp:
		stat.Evals++
	case topdown.ExitOp:
		stat.Successes++
	}
}

func (p *ruleProfiler) Profile() *EvalProfile {
	if p == nil {
		return nil
	}
	return &p.profile
}

// attachRuleProfiler installs a rule profiler tracer when profiling is enabled.
// The returned function yields the collected profile (or nil).
func attachRuleProfiler(ectx *EvalContext) func() *EvalProfile {
	if ectx == nil || !ectx.ruleProfile {
		return func() *EvalProfile { return nil }
	}
	p := newRuleProfiler()
	ectx.queryTracers = append(ectx.queryTracers, p)
	return p.Profile
}

// applyEvalProfile attaches profile to each result. When the result set is empty
// and a profile was collected, a single Result carrying only the profile is
// returned so callers can inspect rule statistics for undefined queries.
func applyEvalProfile(rs ResultSet, profile *EvalProfile) ResultSet {
	if profile == nil {
		return rs
	}
	if len(rs) == 0 {
		return ResultSet{Result{Profile: profile}}
	}
	for i := range rs {
		rs[i].Profile = profile
	}
	return rs
}

var _ topdown.QueryTracer = (*ruleProfiler)(nil)
