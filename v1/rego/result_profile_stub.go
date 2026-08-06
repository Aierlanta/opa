// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

type resultExtra struct{}

type evalProfileState struct{}

// Reference embedded build-tag fields so the default (!profile) build stays lint-clean.
var (
	_ = Result{}.resultExtra
	_ = EvalContext{}.evalProfileState
)
