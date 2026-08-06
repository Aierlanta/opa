// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package ast

// ReconstructTemplateStrings rewrites internal.template_string calls back into
// TemplateString terms where the original components remain representable as
// Rego source. This is used on residual queries and support modules produced by
// partial evaluation so callers are not exposed to the compiler's internal
// lowering of template strings.
func ReconstructTemplateStrings(x any) {
	switch x := x.(type) {
	case *Module:
		for _, rule := range x.Rules {
			ReconstructTemplateStrings(rule)
		}
	case *Rule:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
		foldTemplateStringHeadBindings(x)
	case *ArrayComprehension:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
		x.Term = reconstructTermsDeep(x.Term)
	case *SetComprehension:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
		x.Term = reconstructTermsDeep(x.Term)
	case *ObjectComprehension:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
		x.Key = reconstructTermsDeep(x.Key)
		x.Value = reconstructTermsDeep(x.Value)
	case *Every:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
		x.Domain = reconstructTermsDeep(x.Domain)
	case *Not:
		x.Body = ReconstructTemplateStringsInBody(x.Body)
	case *LogicalAnd:
		x.Lhs = ReconstructTemplateStringsInBody(x.Lhs)
		x.Rhs = ReconstructTemplateStringsInBody(x.Rhs)
	case *LogicalOr:
		x.Lhs = ReconstructTemplateStringsInBody(x.Lhs)
		x.Rhs = ReconstructTemplateStringsInBody(x.Rhs)
	}
}

// ReconstructTemplateStringsInBody returns a body with representable
// internal.template_string calls reconstructed into TemplateString terms.
func ReconstructTemplateStringsInBody(body Body) Body {
	if len(body) == 0 {
		return body
	}

	// Recursively reconstruct nested bodies first so nested template strings
	// inside comprehensions become TemplateString terms before unwrapping.
	body = reconstructNestedBodies(body)

	bindings := collectEqualityBindings(body)

	type replacement struct {
		remove *Expr
		out    *Term // nil => emit TemplateString as a bare term expression
		ts     *TemplateString
		with   []*With
		loc    *Location
	}

	var replacements []replacement
	consumed := NewVarSet()

	for _, expr := range body {
		if expr.Negated {
			continue
		}

		// Call form with output: internal.template_string([parts], out)
		if isInternalTemplateStringExpr(expr) {
			parts, ok := expr.Operand(0).Value.(*Array)
			if !ok {
				continue
			}
			operands := expr.Operands()
			ts, used, ok := reconstructTemplateStringParts(parts, bindings)
			if !ok {
				continue
			}
			consumed.Update(used)
			var out *Term
			if len(operands) >= 2 {
				out = operands[1]
			}
			replacements = append(replacements, replacement{
				remove: expr,
				out:    out,
				ts:     ts,
				with:   expr.With,
				loc:    expr.Loc(),
			})
			continue
		}

		// Bare term form: internal.template_string([parts]) as a Call value.
		if term, ok := expr.Terms.(*Term); ok {
			if parts, ok := templateStringCallParts(term); ok {
				ts, used, ok := reconstructTemplateStringParts(parts, bindings)
				if !ok {
					continue
				}
				consumed.Update(used)
				replacements = append(replacements, replacement{
					remove: expr,
					out:    nil,
					ts:     ts,
					with:   expr.With,
					loc:    expr.Loc(),
				})
				continue
			}
		}

		// Equality where one side is internal.template_string([...]) as a Call term.
		if expr.IsEquality() {
			a, b := expr.Operand(0), expr.Operand(1)
			if parts, ok := templateStringCallParts(a); ok {
				ts, used, ok := reconstructTemplateStringParts(parts, bindings)
				if !ok {
					continue
				}
				consumed.Update(used)
				replacements = append(replacements, replacement{
					remove: expr,
					out:    b,
					ts:     ts,
					with:   expr.With,
					loc:    expr.Loc(),
				})
			} else if parts, ok := templateStringCallParts(b); ok {
				ts, used, ok := reconstructTemplateStringParts(parts, bindings)
				if !ok {
					continue
				}
				consumed.Update(used)
				replacements = append(replacements, replacement{
					remove: expr,
					out:    a,
					ts:     ts,
					with:   expr.With,
					loc:    expr.Loc(),
				})
			}
		}
	}

	if len(replacements) == 0 {
		return body
	}

	remove := make(map[*Expr]bool, len(replacements)+len(consumed))
	for _, r := range replacements {
		remove[r.remove] = true
	}

	// Drop intermediate bindings that exist only to feed template parts.
	for v := range consumed {
		binding, ok := bindings.expr[v]
		if !ok {
			continue
		}
		if varUsedOutside(body, v, remove, binding) {
			continue
		}
		remove[binding] = true
	}

	result := NewBody()
	for _, expr := range body {
		if remove[expr] {
			continue
		}
		result.Append(expr.Copy())
	}

	for _, r := range replacements {
		tsTerm := TemplateStringTerm(false, r.ts.Parts...).SetLocation(r.loc)
		var next *Expr
		if r.out == nil {
			next = NewExpr(tsTerm).SetLocation(r.loc)
		} else if _, isVar := r.out.Value.(Var); isVar {
			next = Equality.Expr(r.out.Copy(), tsTerm).SetLocation(r.loc)
		} else {
			next = Equality.Expr(tsTerm, r.out.Copy()).SetLocation(r.loc)
		}
		if len(r.with) > 0 {
			next.With = make([]*With, len(r.with))
			for i := range r.with {
				next.With[i] = r.with[i].Copy()
			}
		}
		result.Append(next)
	}

	if len(result) == 0 {
		return NewBody(NewExpr(BooleanTerm(true)))
	}
	return foldTemplateStringEqualities(result)
}

// foldTemplateStringEqualities collapses chains such as
// `__local0__ = __local1__; __local1__ = $"..."` into `__local0__ = $"..."`.
func foldTemplateStringEqualities(body Body) Body {
	for {
		tsByVar := map[Var]*Term{}
		tsEq := map[Var]*Expr{}
		for _, expr := range body {
			if expr.Negated || !expr.IsEquality() {
				continue
			}
			a, b := expr.Operand(0), expr.Operand(1)
			if a == nil || b == nil {
				continue
			}
			if v, ok := a.Value.(Var); ok {
				if _, isTS := b.Value.(*TemplateString); isTS {
					tsByVar[v] = b
					tsEq[v] = expr
				}
			}
			if v, ok := b.Value.(Var); ok {
				if _, isTS := a.Value.(*TemplateString); isTS {
					tsByVar[v] = a
					tsEq[v] = expr
				}
			}
		}
		if len(tsByVar) == 0 {
			return body
		}

		var removeTS *Expr
		var removeLink *Expr
		var replacement *Expr

		for _, expr := range body {
			if expr.Negated || !expr.IsEquality() {
				continue
			}
			a, b := expr.Operand(0), expr.Operand(1)
			if a == nil || b == nil {
				continue
			}

			fold := func(keep, maybeVar *Term) bool {
				v, ok := maybeVar.Value.(Var)
				if !ok {
					return false
				}
				tsTerm, ok := tsByVar[v]
				if !ok {
					return false
				}
				uses := 0
				WalkVars(body, func(x Var) bool {
					if x == v {
						uses++
					}
					return false
				})
				if uses != 2 {
					return false
				}
				removeTS = tsEq[v]
				removeLink = expr
				replacement = Equality.Expr(keep.Copy(), tsTerm.Copy()).SetLocation(expr.Loc())
				replacement.With = expr.With
				return true
			}

			if fold(a, b) || fold(b, a) {
				break
			}
		}

		if replacement == nil {
			return body
		}

		next := NewBody()
		for _, expr := range body {
			if expr == removeTS || expr == removeLink {
				continue
			}
			next.Append(expr)
		}
		next.Append(replacement)
		body = next
	}
}

type equalityBindings struct {
	term map[Var]*Term
	expr map[Var]*Expr
}

func collectEqualityBindings(body Body) equalityBindings {
	b := equalityBindings{
		term: map[Var]*Term{},
		expr: map[Var]*Expr{},
	}
	for _, expr := range body {
		if expr.Negated || !expr.IsEquality() {
			continue
		}
		a, c := expr.Operand(0), expr.Operand(1)
		if a == nil || c == nil {
			continue
		}
		if v, ok := a.Value.(Var); ok {
			if _, exists := b.term[v]; !exists {
				b.term[v] = c
				b.expr[v] = expr
			}
		}
		if v, ok := c.Value.(Var); ok {
			if _, exists := b.term[v]; !exists {
				b.term[v] = a
				b.expr[v] = expr
			}
		}
	}
	return b
}

func reconstructNestedBodies(body Body) Body {
	result := NewBody()
	for _, expr := range body {
		cpy := expr.Copy()
		switch terms := cpy.Terms.(type) {
		case *Every:
			terms.Body = ReconstructTemplateStringsInBody(terms.Body)
			terms.Domain = reconstructTermsDeep(terms.Domain)
		case *Not:
			terms.Body = ReconstructTemplateStringsInBody(terms.Body)
		case *LogicalAnd:
			terms.Lhs = ReconstructTemplateStringsInBody(terms.Lhs)
			terms.Rhs = ReconstructTemplateStringsInBody(terms.Rhs)
		case *LogicalOr:
			terms.Lhs = ReconstructTemplateStringsInBody(terms.Lhs)
			terms.Rhs = ReconstructTemplateStringsInBody(terms.Rhs)
		case *Term:
			cpy.Terms = reconstructTermsDeep(terms)
		case []*Term:
			for i := range terms {
				terms[i] = reconstructTermsDeep(terms[i])
			}
		}
		for _, w := range cpy.With {
			w.Value = reconstructTermsDeep(w.Value)
			w.Target = reconstructTermsDeep(w.Target)
		}
		result.Append(cpy)
	}
	return result
}

func reconstructTermsDeep(term *Term) *Term {
	if term == nil {
		return nil
	}
	switch v := term.Value.(type) {
	case *ArrayComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
		v.Term = reconstructTermsDeep(v.Term)
	case *SetComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
		v.Term = reconstructTermsDeep(v.Term)
	case *ObjectComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
		v.Key = reconstructTermsDeep(v.Key)
		v.Value = reconstructTermsDeep(v.Value)
	case *Array:
		for i := range v.Len() {
			v.Set(i, reconstructTermsDeep(v.Elem(i)))
		}
	case Set:
		cpy := NewSet()
		v.Foreach(func(x *Term) {
			cpy.Add(reconstructTermsDeep(x))
		})
		return NewTerm(cpy).SetLocation(term.Loc())
	case Object:
		cpy, _ := v.Map(func(k, val *Term) (*Term, *Term, error) {
			return reconstructTermsDeep(k), reconstructTermsDeep(val), nil
		})
		return NewTerm(cpy).SetLocation(term.Loc())
	case Call:
		for i := 1; i < len(v); i++ {
			v[i] = reconstructTermsDeep(v[i])
		}
	}
	return term
}

func isInternalTemplateStringExpr(expr *Expr) bool {
	return expr.IsCall() && expr.Operator().Equal(InternalTemplateString.Ref())
}

func templateStringCallParts(term *Term) (*Array, bool) {
	call, ok := term.Value.(Call)
	if !ok || len(call) < 2 {
		return nil, false
	}
	if !call.Operator().Equal(InternalTemplateString.Ref()) {
		return nil, false
	}
	arr, ok := call[1].Value.(*Array)
	return arr, ok
}

func reconstructTemplateStringParts(parts *Array, bindings equalityBindings) (*TemplateString, VarSet, bool) {
	consumed := NewVarSet()
	nodes := make([]Node, 0, parts.Len())
	for i := range parts.Len() {
		node, ok := reconstructTemplateStringPart(parts.Elem(i), bindings, consumed)
		if !ok {
			return nil, nil, false
		}
		nodes = append(nodes, node)
	}
	return &TemplateString{Parts: nodes}, consumed, true
}

func reconstructTemplateStringPart(term *Term, bindings equalityBindings, consumed VarSet) (Node, bool) {
	switch v := term.Value.(type) {
	case String, Number, Boolean, Null:
		return term, true

	case Var:
		if bound, ok := bindings.term[v]; ok {
			consumed.Add(v)
			return reconstructTemplateStringPart(bound, bindings, consumed)
		}
		return NewExpr(term), true

	case Set:
		if v.Len() == 1 {
			elem := v.Slice()[0].Copy()
			if vv, ok := elem.Value.(Var); ok {
				if bound, ok := bindings.term[vv]; ok {
					consumed.Add(vv)
					elem = bound.Copy()
				}
			}
			return NewExpr(elem), true
		}
		if v.IsGround() {
			return term, true
		}
		return nil, false

	case *SetComprehension:
		return unwrapTemplateSetComprehension(v)

	case *Array:
		if v.IsGround() {
			return term, true
		}
		return nil, false

	case Object:
		if v.IsGround() {
			return term, true
		}
		return nil, false

	case Call:
		if parts, ok := templateStringCallParts(term); ok {
			ts, used, ok := reconstructTemplateStringParts(parts, bindings)
			if !ok {
				return nil, false
			}
			consumed.Update(used)
			// Nested template strings appear as interpolated expressions, so wrap
			// in an Expr to preserve {$"..."} when serialized.
			return NewExpr(TemplateStringTerm(false, ts.Parts...)), true
		}
		return NewExpr(term), true

	case *TemplateString:
		return NewExpr(term), true

	default:
		// Refs and other term values appear as expression parts.
		return NewExpr(term), true
	}
}

func unwrapTemplateSetComprehension(sc *SetComprehension) (Node, bool) {
	// Expected form after nested reconstruction:
	//   {x | x = expr}  or  {x | x = expr with ...}
	term := sc.Term
	var exprTerm *Term
	var with []*With
	var binding *Expr

	for _, e := range sc.Body {
		if e.Negated || !e.IsEquality() {
			continue
		}
		a, b := e.Operand(0), e.Operand(1)
		if a == nil || b == nil {
			continue
		}
		if a.Equal(term) {
			exprTerm = b
			with = e.With
			binding = e
			break
		}
		if b.Equal(term) {
			exprTerm = a
			with = e.With
			binding = e
			break
		}
	}

	if exprTerm == nil || binding == nil {
		return nil, false
	}

	for _, e := range sc.Body {
		if e != binding {
			return nil, false
		}
	}

	result := NewExpr(exprTerm.Copy())
	if len(with) > 0 {
		result.With = make([]*With, len(with))
		for i := range with {
			result.With[i] = with[i].Copy()
		}
	}
	return result, true
}

func varUsedOutside(body Body, v Var, skip map[*Expr]bool, binding *Expr) bool {
	found := false
	for _, expr := range body {
		if skip[expr] || expr == binding {
			continue
		}
		WalkVars(expr, func(x Var) bool {
			if x == v {
				found = true
				return true
			}
			return false
		})
		if found {
			return true
		}
	}
	return false
}

// foldTemplateStringHeadBindings moves TemplateString values from generated
// head locals into the head when the body only exists to bind them.
func foldTemplateStringHeadBindings(rule *Rule) {
	if rule == nil || rule.Head == nil {
		return
	}

	foldOnce := func() bool {
		bindings := collectEqualityBindings(rule.Body)
		changed := false

		foldTerm := func(t *Term) *Term {
			if t == nil {
				return nil
			}
			v, ok := t.Value.(Var)
			if !ok {
				return t
			}
			bound, ok := bindings.term[v]
			if !ok {
				return t
			}
			if _, ok := bound.Value.(*TemplateString); !ok {
				return t
			}

			uses := 0
			WalkVars(rule, func(x Var) bool {
				if x == v {
					uses++
				}
				return false
			})
			// One use in head + one use in the equality binding.
			if uses != 2 {
				return t
			}

			remove := bindings.expr[v]
			nb := NewBody()
			for _, e := range rule.Body {
				if e != remove {
					nb.Append(e)
				}
			}
			if len(nb) == 0 {
				nb = NewBody(NewExpr(BooleanTerm(true)))
			}
			rule.Body = nb
			changed = true
			return bound.Copy().SetLocation(t.Loc())
		}

		rule.Head.Value = foldTerm(rule.Head.Value)
		rule.Head.Key = foldTerm(rule.Head.Key)
		return changed
	}

	for foldOnce() {
	}
}
