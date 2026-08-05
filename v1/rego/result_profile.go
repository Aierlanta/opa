// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

// Result defines the output of Rego evaluation.
type Result struct {
	Expressions []*ExpressionValue `json:"expressions"`
	Bindings    Vars               `json:"bindings,omitempty"`
	// Profile holds per-rule evaluation statistics when rule profiling is
	// enabled. It is nil when profiling is not enabled.
	Profile *EvalProfile `json:"profile,omitempty"`
}
