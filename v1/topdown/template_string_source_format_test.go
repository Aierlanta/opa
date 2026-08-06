// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package topdown

import (
	"context"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/format"
	"github.com/open-policy-agent/opa/v1/storage"
	inmem "github.com/open-policy-agent/opa/v1/storage/inmem/test"
)

func TestPartialEvalTemplateStringSourceFormat(t *testing.T) {
	ctx := context.Background()
	compiler := ast.MustCompileModules(map[string]string{"t.rego": `package test
p := $"hello {input.name}"
q := $"outer {$"inner {input.x}"}"
`})
	store := inmem.New()
	txn, err := store.NewTransaction(ctx, storage.TransactionParams{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Abort(ctx, txn)
	qc := compiler.QueryCompiler()
	compiled, err := qc.Compile(ast.MustParseBody("data.test.p = x; data.test.q = y"))
	if err != nil {
		t.Fatal(err)
	}
	q := NewQuery(compiled).WithCompiler(compiler).WithQueryCompiler(qc).WithStore(store).WithTransaction(txn).WithUnknowns([]*ast.Term{ast.MustParseTerm("input")})
	q.genvarprefix = "x"
	partials, _, err := q.PartialRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, body := range partials {
		src, err := format.Ast(body)
		if err != nil {
			t.Fatal(err)
		}
		s := string(src)
		t.Logf("formatted Q%d:\n%s", i, s)
		if strings.Contains(s, "internal.template_string") {
			t.Fatalf("source format leaked internal: %s", s)
		}
		if !strings.Contains(s, `$"hello {input.name}"`) {
			t.Fatalf("missing hello template in source: %s", s)
		}
		if !strings.Contains(s, `$"outer {$"inner {input.x}"}"`) && !strings.Contains(s, `$"inner {input.x}"`) {
			t.Fatalf("missing nested template in source: %s", s)
		}
	}
}
