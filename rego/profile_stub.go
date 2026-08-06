// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build !profile

package rego

import v1 "github.com/open-policy-agent/opa/v1/rego"

// EnableRuleProfile is a no-op unless OPA is built with the "profile" build tag.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return v1.EnableRuleProfile(yes)
}

// EvalRuleProfile is a no-op unless OPA is built with the "profile" build tag.
func EvalRuleProfile(yes bool) EvalOption {
	return v1.EvalRuleProfile(yes)
}
