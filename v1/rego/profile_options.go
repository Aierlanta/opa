// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// EnableRuleProfile enables or disables rule evaluation profiling when the
// Rego object is constructed. Profiling results are attached to each Result
// under the Profile field.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		r.ruleProfile = yes
	}
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation.
func EvalRuleProfile(enabled bool) EvalOption {
	return func(e *EvalContext) {
		e.ruleProfileEnabled = enabled
	}
}

// ruleProfileTracer collects per-rule evaluation statistics during top-down
// evaluation by observing Enter and Exit events on rule nodes.
type ruleProfileTracer struct {
	profile *EvalProfile
}

func newRuleProfileTracer() *ruleProfileTracer {
	return &ruleProfileTracer{
		profile: newEvalProfile(),
	}
}

func (t *ruleProfileTracer) Enabled() bool {
	return t != nil && t.profile != nil
}

func (*ruleProfileTracer) Config() topdown.TraceConfig {
	return topdown.TraceConfig{PlugLocalVars: false}
}

func (t *ruleProfileTracer) TraceEvent(event topdown.Event) {
	rule, ok := event.Node.(*ast.Rule)
	if !ok || rule == nil {
		return
	}
	// Prefer Path for a stable fully-qualified document path; fall back to Ref.
	var path string
	if rule.Module != nil {
		path = rule.Ref().GroundPrefix().String()
	} else {
		return
	}
	switch event.Op {
	case topdown.EnterOp:
		t.profile.recordEval(path)
	case topdown.ExitOp:
		t.profile.recordSuccess(path)
	}
}
