// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package ast

import (
	"testing"
)

func TestReconstructTemplateStringsInBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note   string
		module string
		exp    string
	}{
		{
			note: "simple residual from compiled rule body",
			module: `package test
p := $"hello {input.name}"`,
			exp: `x = $"hello {input.name}"`,
		},
		{
			note: "var expression becomes set-wrapped part",
			module: `package test
p := msg if {
	name := input.name
	msg := $"hello {name}"
}`,
			exp: `x = $"hello {input.name}"`,
		},
		{
			note: "nested template strings",
			module: `package test
p := $"outer {$"inner {input.x}"}"`,
			exp: `x = $"outer {$"inner {input.x}"}"`,
		},
		{
			note: "multiple interpolations",
			module: `package test
p := $"a {input.x} b {input.y}"`,
			exp: `x = $"a {input.x} b {input.y}"`,
		},
		{
			note: "with modifier on expression",
			module: `package test
a := input
p := $"{a with input as 42}"`,
			exp: `x = $"{data.test.a with input as 42}"`,
		},
		{
			note: "residual call expression",
			module: `package test
p := $"sum {input.a + input.b}"`,
			exp: `x = $"sum {input.a + input.b}"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			c := MustCompileModules(map[string]string{"test.rego": tc.module})
			rule := c.Modules["test.rego"].Rules[len(c.Modules["test.rego"].Rules)-1]

			// Simulate PE plugging the rule head value var as query var x.
			body := rule.Body.Copy()
			headVar, ok := rule.Head.Value.Value.(Var)
			if !ok {
				t.Fatalf("expected head value var, got %v", rule.Head.Value)
			}
			transformed, err := TransformVars(body, func(v Var) (Value, error) {
				if v == headVar {
					return Var("x"), nil
				}
				return v, nil
			})
			if err != nil {
				t.Fatal(err)
			}

			got := ReconstructTemplateStringsInBody(transformed.(Body))
			exp := MustParseBody(tc.exp)
			if Compare(got, exp) != 0 {
				t.Fatalf("expected:\n\n%v\n\ngot:\n\n%v", exp, got)
			}
		})
	}
}

func TestReconstructTemplateStringsInModule(t *testing.T) {
	t.Parallel()

	module := MustParseModule(`package partial.test
q = __local1__ if {
	__local2__ = {__local0__ | __local0__ = input.x}
	internal.template_string(["hi ", __local2__], __local1__)
}`)

	ReconstructTemplateStrings(module)

	exp := MustParseModule(`package partial.test
q = $"hi {input.x}" if {
	true
}`)

	if !module.Equal(exp) {
		t.Fatalf("expected:\n\n%v\n\ngot:\n\n%v", exp, module)
	}
}

func TestReconstructTemplateStringsCallTermForm(t *testing.T) {
	t.Parallel()

	body := MustParseBody(`__localq3__ = {__localq1__ | __localq1__ = input.name}; __localq2__ = internal.template_string(["hello ", __localq3__])`)
	got := ReconstructTemplateStringsInBody(body)
	exp := MustParseBody(`__localq2__ = $"hello {input.name}"`)
	if Compare(got, exp) != 0 {
		t.Fatalf("expected:\n\n%v\n\ngot:\n\n%v", exp, got)
	}
}

func TestReconstructTemplateStringsUnifiedOutput(t *testing.T) {
	t.Parallel()

	body := MustParseBody(`__local2__ = {__local0__ | __local0__ = input.x}; internal.template_string(["hi ", __local2__], "hi alice")`)
	got := ReconstructTemplateStringsInBody(body)
	exp := MustParseBody(`$"hi {input.x}" = "hi alice"`)
	if Compare(got, exp) != 0 {
		t.Fatalf("expected:\n\n%v\n\ngot:\n\n%v", exp, got)
	}
}

func TestReconstructTemplateStringsTermCallForm(t *testing.T) {
	t.Parallel()

	// Simulate PE plugging a Call term (not a call expression) into the residual.
	body := MustParseBody(`__local2__ = {__local0__ | __local0__ = input.name}; internal.template_string(["hello ", __local2__])`)
	// Force the second expression into term form (Terms *Term containing Call).
	callExpr := body[1]
	ops := callExpr.Operands()
	callTerm := CallTerm(append([]*Term{NewTerm(callExpr.Operator())}, ops...)...)
	body[1] = NewExpr(callTerm).SetLocation(callExpr.Loc())

	got := ReconstructTemplateStringsInBody(body)
	exp := MustParseBody(`$"hello {input.name}"`)
	if Compare(got, exp) != 0 {
		t.Fatalf("expected:\n\n%v\n\ngot:\n\n%v", exp, got)
	}
}
