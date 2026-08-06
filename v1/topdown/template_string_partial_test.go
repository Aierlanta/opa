// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package topdown

import (
	"context"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/storage"
	inmem "github.com/open-policy-agent/opa/v1/storage/inmem/test"
)

func TestPartialEvalReconstructsTemplateStrings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note            string
		modules         []string
		query           string
		disableInlining []string
		wantQueries     []string
		wantSupport     []string
	}{
		{
			note: "residual interpolated value",
			modules: []string{`package test
				p := $"hello {input.name}"
			`},
			query:       "data.test.p = x",
			wantQueries: []string{`x = $"hello {input.name}"`},
		},
		{
			note: "multiple residual interpolations",
			modules: []string{`package test
				p := $"a {input.x} b {input.y}"
			`},
			query:       "data.test.p = x",
			wantQueries: []string{`x = $"a {input.x} b {input.y}"`},
		},
		{
			note: "nested residual template strings",
			modules: []string{`package test
				p := $"outer {$"inner {input.x}"}"
			`},
			query:       "data.test.p = x",
			wantQueries: []string{`x = $"outer {$"inner {input.x}"}"`},
		},
		{
			note: "copy-propagated set-wrapped var",
			modules: []string{`package test
				p := msg if {
					name := input.name
					msg := $"hello {name}"
				}
			`},
			query:       "data.test.p = x",
			wantQueries: []string{`x = $"hello {input.name}"`},
		},
		{
			note: "unified with ground output",
			modules: []string{`package test
				q := $"hi {input.x}"
				p if { q == "hi alice" }
			`},
			query:       "data.test.p",
			wantQueries: []string{`$"hi {input.x}" = "hi alice"`},
		},
		{
			note: "support module reconstruction",
			modules: []string{`package test
				q := $"hi {input.x}"
				p if { q == "hi alice" }
			`},
			query:           "data.test.p",
			disableInlining: []string{"data.test.q"},
			wantQueries:     []string{`data.partial.test.q = "hi alice"`},
			wantSupport: []string{`package partial.test
				q = $"hi {input.x}" if { true }
			`},
		},
		{
			note: "with modifier preserved",
			modules: []string{`package test
				a := input
				p := $"{a with input as 42}"
			`},
			query:       "data.test.p = x",
			wantQueries: []string{`x = $"{data.test.a with input as 42}"`},
		},
		{
			note:        "query-level template string call term",
			modules:     []string{`package test`},
			query:       `x = $"hello {input.name}"`,
			wantQueries: []string{`x = $"hello {input.name}"`},
		},
		{
			note: "bare residual query value",
			modules: []string{`package test
				p := $"hello {input.name}"
			`},
			query:       "data.test.p",
			wantQueries: []string{`$"hello {input.name}"`},
		},
	}

	ctx := context.Background()
	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			mods := map[string]string{}
			for i, m := range tc.modules {
				mods[string(rune('a'+i))+".rego"] = m
			}
			compiler := ast.MustCompileModules(mods)
			store := inmem.New()
			txn, err := store.NewTransaction(ctx, storage.TransactionParams{})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Abort(ctx, txn)

			qc := compiler.QueryCompiler()
			compiled, err := qc.Compile(ast.MustParseBody(tc.query))
			if err != nil {
				t.Fatal(err)
			}

			disable := make([]ast.Ref, len(tc.disableInlining))
			for i, s := range tc.disableInlining {
				disable[i] = ast.MustParseRef(s)
			}

			query := NewQuery(compiled).
				WithCompiler(compiler).
				WithQueryCompiler(qc).
				WithStore(store).
				WithTransaction(txn).
				WithUnknowns([]*ast.Term{ast.MustParseTerm("input")}).
				WithDisableInlining(disable)
			query.genvarprefix = "x"

			partials, support, err := query.PartialRun(ctx)
			if err != nil {
				t.Fatal(err)
			}

			if len(partials) != len(tc.wantQueries) {
				t.Fatalf("expected %d queries, got %d: %v", len(tc.wantQueries), len(partials), partials)
			}
			for i, want := range tc.wantQueries {
				exp := ast.MustParseBody(want)
				if ast.Compare(partials[i], exp) != 0 {
					t.Fatalf("query %d: expected:\n\n%v\n\ngot:\n\n%v", i, exp, partials[i])
				}
				if containsInternalTemplateString(partials[i]) {
					t.Fatalf("query %d still contains internal.template_string: %v", i, partials[i])
				}
			}

			if len(support) != len(tc.wantSupport) {
				t.Fatalf("expected %d support modules, got %d: %v", len(tc.wantSupport), len(support), support)
			}
			for i, want := range tc.wantSupport {
				exp := ast.MustParseModule(want)
				if !support[i].Equal(exp) {
					t.Fatalf("support %d: expected:\n\n%v\n\ngot:\n\n%v", i, exp, support[i])
				}
				if containsInternalTemplateString(support[i]) {
					t.Fatalf("support %d still contains internal.template_string: %v", i, support[i])
				}
			}
		})
	}
}

func containsInternalTemplateString(x any) bool {
	found := false
	ast.WalkExprs(x, func(expr *ast.Expr) bool {
		if expr.IsCall() && expr.Operator().Equal(ast.InternalTemplateString.Ref()) {
			found = true
			return true
		}
		return false
	})
	if found {
		return true
	}
	ast.WalkTerms(x, func(term *ast.Term) bool {
		if call, ok := term.Value.(ast.Call); ok && call.Operator().Equal(ast.InternalTemplateString.Ref()) {
			found = true
			return true
		}
		return false
	})
	return found
}

// TestPartialEvalTemplateStringReuseFurtherPE mirrors PartialResult reuse:
// residual queries containing reconstructed $"..." must recompile and PE again
// without leaking internal.template_string.
func TestPartialEvalTemplateStringReuseFurtherPE(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	compiler := ast.MustCompileModules(map[string]string{
		"test.rego": `package test
p := $"a {input.x} b {input.y}"
`,
	})
	store := inmem.New()
	txn, err := store.NewTransaction(ctx, storage.TransactionParams{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Abort(ctx, txn)

	qc := compiler.QueryCompiler()
	compiled, err := qc.Compile(ast.MustParseBody("data.test.p = x"))
	if err != nil {
		t.Fatal(err)
	}

	q1 := NewQuery(compiled).
		WithCompiler(compiler).
		WithQueryCompiler(qc).
		WithStore(store).
		WithTransaction(txn).
		WithUnknowns([]*ast.Term{ast.MustParseTerm("input")})
	q1.genvarprefix = "x"

	partials, _, err := q1.PartialRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(partials) != 1 {
		t.Fatalf("expected 1 query, got %d: %v", len(partials), partials)
	}
	if containsInternalTemplateString(partials[0]) {
		t.Fatalf("first PE leaked internal.template_string: %v", partials[0])
	}

	// Recompile residual query source (same path as feeding Partial() output
	// back into another Rego for further PE / PartialResult reuse).
	fresh := ast.NewCompiler()
	fresh.Compile(map[string]*ast.Module{})
	if fresh.Failed() {
		t.Fatal(fresh.Errors)
	}
	qc2 := fresh.QueryCompiler()
	recompiled, err := qc2.Compile(ast.MustParseBody(partials[0].String()))
	if err != nil {
		t.Fatalf("recompile residual template-string query: %v", err)
	}

	txn2, err := store.NewTransaction(ctx, storage.TransactionParams{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Abort(ctx, txn2)

	q2 := NewQuery(recompiled).
		WithCompiler(fresh).
		WithQueryCompiler(qc2).
		WithStore(store).
		WithTransaction(txn2).
		WithUnknowns([]*ast.Term{ast.MustParseTerm("input.y")}).
		WithInput(ast.MustParseTerm(`{"x": "X"}`))
	q2.genvarprefix = "x"

	partials2, _, err := q2.PartialRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(partials2) != 1 {
		t.Fatalf("expected 1 residual after reuse PE, got %d: %v", len(partials2), partials2)
	}
	if containsInternalTemplateString(partials2[0]) {
		t.Fatalf("second PE leaked internal.template_string: %v", partials2[0])
	}
	if !strings.Contains(partials2[0].String(), "input.y") {
		t.Fatalf("expected input.y to remain residual, got %v", partials2[0])
	}
}
