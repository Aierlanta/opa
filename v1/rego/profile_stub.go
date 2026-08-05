// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

// EvalProfile is a placeholder type used when the profile build tag is not
// enabled. Rule evaluation profiling is unavailable in this build.
type EvalProfile struct{}

func setupRuleProfile(*EvalContext) *EvalProfile { return nil }

func attachEvalProfile(rs ResultSet, _ *EvalProfile) ResultSet { return rs }

func withRuleProfileEvalOption(opts []EvalOption, _ bool) []EvalOption { return opts }
