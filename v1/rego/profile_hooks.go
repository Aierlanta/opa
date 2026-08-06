// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// EnableRuleProfile enables or disables rule evaluation profiling at Rego
// construction time. When enabled, each Result in the ResultSet includes a
// non-nil Profile summarizing rule evaluation counts.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		r.ruleProfile = yes
	}
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query evaluation.
func EvalRuleProfile(yes bool) EvalOption {
	return func(e *EvalContext) {
		e.ruleProfileEnabled = yes
	}
}

type ruleProfiler struct {
	profile *EvalProfile
	active  map[uint64]*activeRuleEval
}

type activeRuleEval struct {
	path      string
	succeeded bool
}

func newRuleProfiler() *ruleProfiler {
	return &ruleProfiler{
		profile: &EvalProfile{stats: make(map[string]*RuleStat)},
		active:  make(map[uint64]*activeRuleEval),
	}
}

func (*ruleProfiler) Enabled() bool { return true }

func (*ruleProfiler) Config() topdown.TraceConfig {
	return topdown.TraceConfig{PlugLocalVars: false}
}

func (p *ruleProfiler) TraceEvent(event topdown.Event) {
	rule, ok := event.Node.(*ast.Rule)
	if !ok || rule.Module == nil {
		return
	}
	path := ast.RulePath(rule)
	switch event.Op {
	case topdown.EnterOp:
		p.profile.recordEnter(path)
		p.active[event.QueryID] = &activeRuleEval{path: path}
	case topdown.ExitOp:
		if a := p.active[event.QueryID]; a != nil && !a.succeeded {
			a.succeeded = true
			p.profile.recordSuccess(a.path)
		}
	case topdown.FailOp:
		delete(p.active, event.QueryID)
	}
}

func setupRuleProfile(ectx *EvalContext) {
	if !ectx.ruleProfileEnabled {
		return
	}
	p := newRuleProfiler()
	ectx.ruleProfile = p.profile
	ectx.queryTracers = append(ectx.queryTracers, p)
}

func attachRuleProfile(rs ResultSet, ectx *EvalContext) ResultSet {
	if ectx.ruleProfile == nil {
		return rs
	}
	for i := range rs {
		rs[i].Profile = ectx.ruleProfile
	}
	return rs
}
