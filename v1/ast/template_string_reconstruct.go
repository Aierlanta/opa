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
		for ; x != nil; x = x.Else {
			x.Body = ReconstructTemplateStringsInBody(x.Body)
			foldTemplateStringHeadBindings(x)
		}
	case *Term:
		reconstructTermsDeep(x)
	}
}

// ReconstructTemplateStringsInBody returns a body with representable
// internal.template_string calls reconstructed into TemplateString terms.
func ReconstructTemplateStringsInBody(body Body) Body {
	if len(body) == 0 {
		return body
	}

	body = reconstructNestedBodies(body)
	bindings := collectEqualityBindings(body)

	consumed := NewVarSet()
	result := NewBody()

	for _, expr := range body {
		// Form: internal.template_string(parts[, output]) as a call expression
		if isInternalTemplateStringExpr(expr) {
			parts, ok := templateStringCallParts(expr.Operand(0))
			if !ok {
				result.Append(expr)
				continue
			}
			ts, used, ok := reconstructTemplateStringParts(parts, bindings)
			if !ok {
				result.Append(expr)
				continue
			}
			consumed.Update(used)

			out := expr.Operand(1)
			tpl := NewTerm(ts).SetLocation(expr.Loc())
			if out != nil {
				result.Append(templateStringOutputExpr(out, tpl, expr))
			} else {
				result.Append(NewExpr(tpl).SetLocation(expr.Loc()))
			}
			continue
		}

		// Form: internal.template_string(parts) as a term expression (value-position call).
		// Partial evaluation can plug a Call term into the residual instead of a
		// call expression with an explicit output operand.
		if term, ok := expr.Terms.(*Term); ok && isInternalTemplateStringTerm(term) {
			parts, ok := templateStringCallPartsFromCall(term.Value.(Call))
			if !ok {
				result.Append(expr)
				continue
			}
			ts, used, ok := reconstructTemplateStringParts(parts, bindings)
			if !ok {
				result.Append(expr)
				continue
			}
			consumed.Update(used)
			tpl := NewTerm(ts).SetLocation(expr.Loc())
			out := NewExpr(tpl).SetLocation(expr.Loc())
			out.With = expr.With
			result.Append(out)
			continue
		}

		// Form: lhs = internal.template_string(parts)  (or swapped)
		if expr.IsEquality() {
			lhs, rhs := expr.Operand(0), expr.Operand(1)
			var callTerm, other *Term
			switch {
			case isInternalTemplateStringTerm(lhs):
				callTerm, other = lhs, rhs
			case isInternalTemplateStringTerm(rhs):
				callTerm, other = rhs, lhs
			}
			if callTerm != nil {
				parts, ok := templateStringCallPartsFromCall(callTerm.Value.(Call))
				if !ok {
					result.Append(expr)
					continue
				}
				ts, used, ok := reconstructTemplateStringParts(parts, bindings)
				if !ok {
					result.Append(expr)
					continue
				}
				consumed.Update(used)
				tpl := NewTerm(ts).SetLocation(callTerm.Loc())
				result.Append(templateStringOutputExpr(other, tpl, expr))
				continue
			}
		}

		result.Append(expr)
	}

	result = foldTemplateStringEqualities(result)
	result = removeDeadGeneratedBindings(result, consumed)
	if len(result) == 0 {
		result = NewBody(NewExpr(BooleanTerm(true)))
	}
	return result
}

// foldTemplateStringEqualities collapses chains such as
// `__local0__ = __local1__; __local1__ = $"..."` into `__local0__ = $"..."`.
func foldTemplateStringEqualities(body Body) Body {
	// Collect vars unified with a TemplateString.
	tplFor := map[Var]*Term{}
	for _, expr := range body {
		if !expr.IsEquality() || expr.Negated {
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		if v, ok := lhs.Value.(Var); ok {
			if _, ok := rhs.Value.(*TemplateString); ok {
				tplFor[v] = rhs
			}
		}
		if v, ok := rhs.Value.(Var); ok {
			if _, ok := lhs.Value.(*TemplateString); ok {
				tplFor[v] = lhs
			}
		}
	}
	if len(tplFor) == 0 {
		return body
	}

	// Propagate through var-var equalities: if x = y and y = $"...", then x = $"...".
	changed := true
	for changed {
		changed = false
		for _, expr := range body {
			if !expr.IsEquality() || expr.Negated {
				continue
			}
			lhs, rhs := expr.Operand(0), expr.Operand(1)
			lv, lok := lhs.Value.(Var)
			rv, rok := rhs.Value.(Var)
			if !lok || !rok {
				continue
			}
			if t, ok := tplFor[rv]; ok {
				if _, exists := tplFor[lv]; !exists {
					tplFor[lv] = t
					changed = true
				}
			}
			if t, ok := tplFor[lv]; ok {
				if _, exists := tplFor[rv]; !exists {
					tplFor[rv] = t
					changed = true
				}
			}
		}
	}

	next := NewBody()
	for _, expr := range body {
		if !expr.IsEquality() || expr.Negated {
			next.Append(expr)
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)

		// Already var = $"..." — keep.
		if _, ok := lhs.Value.(Var); ok {
			if _, ok := rhs.Value.(*TemplateString); ok {
				next.Append(expr)
				continue
			}
		}
		if _, ok := rhs.Value.(Var); ok {
			if _, ok := lhs.Value.(*TemplateString); ok {
				next.Append(expr)
				continue
			}
		}

		// Fold var = var where one side has a known TemplateString.
		if lv, ok := lhs.Value.(Var); ok {
			if rv, ok := rhs.Value.(Var); ok {
				if t, ok := tplFor[rv]; ok {
					eq := Equality.Expr(lhs, t).SetLocation(expr.Loc())
					eq.With = expr.With
					next.Append(eq)
					_ = lv
					continue
				}
				if t, ok := tplFor[lv]; ok {
					eq := Equality.Expr(rhs, t).SetLocation(expr.Loc())
					eq.With = expr.With
					next.Append(eq)
					continue
				}
			}
		}
		next.Append(expr)
	}

	// Drop redundant generated-var = $"..." bindings when the TemplateString
	// has been substituted onto another live equality.
	tplFor = map[Var]*Term{}
	for _, expr := range next {
		if !expr.IsEquality() || expr.Negated {
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		if v, ok := lhs.Value.(Var); ok {
			if _, ok := rhs.Value.(*TemplateString); ok {
				tplFor[v] = rhs
			}
		}
		if v, ok := rhs.Value.(Var); ok {
			if _, ok := lhs.Value.(*TemplateString); ok {
				tplFor[v] = lhs
			}
		}
	}

	final := NewBody()
	for _, expr := range next {
		if !expr.IsEquality() || expr.Negated {
			final.Append(expr)
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		var v Var
		var tpl *Term
		switch {
		case isVar(lhs) && isTemplateStringTerm(rhs):
			v = lhs.Value.(Var)
			tpl = rhs
		case isVar(rhs) && isTemplateStringTerm(lhs):
			v = rhs.Value.(Var)
			tpl = lhs
		default:
			final.Append(expr)
			continue
		}
		if !v.IsGenerated() {
			final.Append(expr)
			continue
		}
		// Drop generated intermediates only when a non-generated var already
		// holds the same TemplateString (e.g. query var x = $"...").
		liveElsewhere := false
		for _, other := range next {
			if other == expr || !other.IsEquality() || other.Negated {
				continue
			}
			ol, or := other.Operand(0), other.Operand(1)
			switch {
			case isTemplateStringTerm(or) && or.Equal(tpl):
				if ov, ok := ol.Value.(Var); ok && !ov.IsGenerated() {
					liveElsewhere = true
				}
			case isTemplateStringTerm(ol) && ol.Equal(tpl):
				if ov, ok := or.Value.(Var); ok && !ov.IsGenerated() {
					liveElsewhere = true
				}
			}
			if liveElsewhere {
				break
			}
		}
		if liveElsewhere {
			continue
		}
		final.Append(expr)
	}
	return final
}

type equalityBindings struct {
	m map[Var]*Term
}

func collectEqualityBindings(body Body) equalityBindings {
	b := equalityBindings{m: make(map[Var]*Term, len(body))}
	for _, expr := range body {
		if !expr.IsEquality() || expr.Negated {
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		if v, ok := lhs.Value.(Var); ok {
			b.m[v] = rhs
		}
		if v, ok := rhs.Value.(Var); ok {
			if _, exists := b.m[v]; !exists {
				b.m[v] = lhs
			}
		}
	}
	return b
}

func reconstructNestedBodies(body Body) Body {
	for i, expr := range body {
		body[i] = reconstructExprNested(expr)
	}
	return body
}

func reconstructExprNested(expr *Expr) *Expr {
	vis := NewGenericVisitor(func(x any) bool {
		switch x := x.(type) {
		case *SetComprehension:
			x.Body = ReconstructTemplateStringsInBody(x.Body)
			return true
		case *ArrayComprehension:
			x.Body = ReconstructTemplateStringsInBody(x.Body)
			return true
		case *ObjectComprehension:
			x.Body = ReconstructTemplateStringsInBody(x.Body)
			return true
		case *Every:
			x.Body = ReconstructTemplateStringsInBody(x.Body)
			return true
		}
		return false
	})
	vis.Walk(expr)
	return expr
}

func reconstructTermsDeep(term *Term) *Term {
	if term == nil {
		return nil
	}
	switch v := term.Value.(type) {
	case Call:
		if v.Operator().Equal(InternalTemplateString.Ref()) {
			parts, ok := templateStringCallPartsFromCall(v)
			if ok {
				ts, _, ok := reconstructTemplateStringParts(parts, equalityBindings{m: map[Var]*Term{}})
				if ok {
					term.Value = ts
				}
			}
		}
	case *SetComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
	case *ArrayComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
	case *ObjectComprehension:
		v.Body = ReconstructTemplateStringsInBody(v.Body)
	}
	return term
}

func isInternalTemplateStringExpr(expr *Expr) bool {
	return expr != nil && expr.IsCall() && !expr.IsEquality() && !expr.IsAssignment() &&
		expr.Operator().Equal(InternalTemplateString.Ref())
}

func isInternalTemplateStringTerm(term *Term) bool {
	if term == nil {
		return false
	}
	call, ok := term.Value.(Call)
	return ok && call.Operator().Equal(InternalTemplateString.Ref())
}

func isTemplateStringTerm(term *Term) bool {
	if term == nil {
		return false
	}
	_, ok := term.Value.(*TemplateString)
	return ok
}

func templateStringCallParts(term *Term) (*Array, bool) {
	if term == nil {
		return nil, false
	}
	arr, ok := term.Value.(*Array)
	return arr, ok
}

func templateStringCallPartsFromCall(call Call) (*Array, bool) {
	ops := call.Operands()
	if len(ops) < 1 {
		return nil, false
	}
	return templateStringCallParts(ops[0])
}

func reconstructTemplateStringParts(parts *Array, bindings equalityBindings) (*TemplateString, VarSet, bool) {
	if parts == nil {
		return nil, nil, false
	}
	consumed := NewVarSet()
	out := make([]Node, 0, parts.Len())
	for i := range parts.Len() {
		part, ok := reconstructTemplateStringPart(parts.Elem(i), bindings, consumed)
		if !ok {
			return nil, nil, false
		}
		out = append(out, part)
	}
	return &TemplateString{Parts: out}, consumed, true
}

func reconstructTemplateStringPart(term *Term, bindings equalityBindings, consumed VarSet) (Node, bool) {
	if term == nil {
		return nil, false
	}

	// Follow generated intermediate bindings.
	for {
		v, ok := term.Value.(Var)
		if !ok {
			break
		}
		next, ok := bindings.m[v]
		if !ok {
			break
		}
		consumed.Add(v)
		term = next
	}

	switch v := term.Value.(type) {
	case String:
		return term, true

	case Set:
		if v.Len() != 1 {
			return nil, false
		}
		elem := v.Slice()[0]
		for {
			ev, ok := elem.Value.(Var)
			if !ok {
				break
			}
			next, ok := bindings.m[ev]
			if !ok {
				break
			}
			consumed.Add(ev)
			elem = next
		}
		return exprFromInterpolatedTerm(elem, bindings, consumed)

	case *SetComprehension:
		return unwrapTemplateSetComprehension(v)

	case Call:
		if v.Operator().Equal(InternalTemplateString.Ref()) {
			parts, ok := templateStringCallPartsFromCall(v)
			if !ok {
				return nil, false
			}
			ts, used, ok := reconstructTemplateStringParts(parts, bindings)
			if !ok {
				return nil, false
			}
			consumed.Update(used)
			return &Expr{Terms: NewTerm(ts).SetLocation(term.Loc())}, true
		}
		return nil, false

	case *TemplateString:
		return &Expr{Terms: term}, true

	default:
		return nil, false
	}
}

func exprFromInterpolatedTerm(elem *Term, bindings equalityBindings, consumed VarSet) (Node, bool) {
	if ts, ok := elem.Value.(*TemplateString); ok {
		return &Expr{Terms: NewTerm(ts).SetLocation(elem.Loc())}, true
	}
	if isInternalTemplateStringTerm(elem) {
		parts, ok := templateStringCallPartsFromCall(elem.Value.(Call))
		if !ok {
			return nil, false
		}
		ts, used, ok := reconstructTemplateStringParts(parts, bindings)
		if !ok {
			return nil, false
		}
		consumed.Update(used)
		return &Expr{Terms: NewTerm(ts).SetLocation(elem.Loc())}, true
	}
	if sc, ok := elem.Value.(*SetComprehension); ok {
		return unwrapTemplateSetComprehension(sc)
	}
	if call, ok := elem.Value.(Call); ok {
		return &Expr{Terms: []*Term(call)}, true
	}
	return &Expr{Terms: elem}, true
}

func unwrapTemplateSetComprehension(sc *SetComprehension) (Node, bool) {
	if sc == nil {
		return nil, false
	}

	body := ReconstructTemplateStringsInBody(sc.Body.Copy())

	var (
		value *Term
		with  []*With
	)

	for _, expr := range body {
		if !expr.IsEquality() || expr.Negated {
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		switch {
		case lhs.Equal(sc.Term):
			if value != nil && !value.Equal(rhs) {
				return nil, false
			}
			value = rhs
			with = expr.With
		case rhs.Equal(sc.Term):
			if value != nil && !value.Equal(lhs) {
				return nil, false
			}
			value = lhs
			with = expr.With
		}
	}
	if value == nil {
		return nil, false
	}

	expanded := expandComprehensionCapture(value, body)
	if expanded == nil {
		return nil, false
	}

	if isInternalTemplateStringTerm(expanded) {
		parts, ok := templateStringCallPartsFromCall(expanded.Value.(Call))
		if !ok {
			return nil, false
		}
		ts, _, ok := reconstructTemplateStringParts(parts, collectEqualityBindings(body))
		if !ok {
			return nil, false
		}
		expanded = NewTerm(ts).SetLocation(expanded.Loc())
	}

	// Call expressions in template parts use Terms []*Term (call expr form),
	// matching what the parser produces for $"... {a + b}".
	if call, ok := expanded.Value.(Call); ok {
		return &Expr{Terms: []*Term(call), With: copyWiths(with)}, true
	}
	return &Expr{Terms: expanded, With: copyWiths(with)}, true
}

// expandComprehensionCapture rewrites a set-comprehension capture value back into
// a closed expression by substituting generated locals and turning output-arg
// builtin calls (e.g. plus(a, b, out)) into expression call terms (plus(a, b)).
func expandComprehensionCapture(term *Term, body Body) *Term {
	if term == nil {
		return nil
	}

	eq := collectEqualityBindings(body)
	callByOutput := map[Var]*Expr{}
	for _, expr := range body {
		if expr.Negated || !expr.IsCall() || expr.IsEquality() || expr.IsAssignment() {
			continue
		}
		ops := expr.Operands()
		if len(ops) == 0 {
			continue
		}
		out := ops[len(ops)-1]
		if v, ok := out.Value.(Var); ok && v.IsGenerated() {
			callByOutput[v] = expr
		}
	}

	var expand func(*Term, VarSet) *Term
	expand = func(t *Term, seen VarSet) *Term {
		if t == nil {
			return nil
		}
		switch v := t.Value.(type) {
		case Var:
			if seen.Contains(v) {
				return t
			}
			nextSeen := seen.Copy()
			nextSeen.Add(v)
			if expr, ok := callByOutput[v]; ok {
				ops := expr.Operands()
				// Drop output operand; rebuild as a call term.
				args := make([]*Term, 0, len(ops)-1+1)
				args = append(args, NewTerm(expr.Operator()).SetLocation(expr.Loc()))
				for _, op := range ops[:len(ops)-1] {
					expanded := expand(op, nextSeen)
					if expanded == nil {
						return nil
					}
					args = append(args, expanded)
				}
				return CallTerm(args...).SetLocation(t.Loc())
			}
			if bound, ok := eq.m[v]; ok {
				return expand(bound, nextSeen)
			}
			return t
		case Call:
			ops := v.Operands()
			args := make([]*Term, 0, len(ops)+1)
			args = append(args, v[0])
			for _, op := range ops {
				expanded := expand(op, seen)
				if expanded == nil {
					return nil
				}
				args = append(args, expanded)
			}
			return CallTerm(args...).SetLocation(t.Loc())
		case Ref:
			ref := make(Ref, len(v))
			for i, p := range v {
				expanded := expand(p, seen)
				if expanded == nil {
					return nil
				}
				ref[i] = expanded
			}
			return NewTerm(ref).SetLocation(t.Loc())
		case *Array:
			elems := make([]*Term, v.Len())
			for i := range v.Len() {
				expanded := expand(v.Elem(i), seen)
				if expanded == nil {
					return nil
				}
				elems[i] = expanded
			}
			return NewTerm(NewArray(elems...)).SetLocation(t.Loc())
		case Set:
			var elems []*Term
			var failed bool
			v.Foreach(func(elem *Term) {
				if failed {
					return
				}
				expanded := expand(elem, seen)
				if expanded == nil {
					failed = true
					return
				}
				elems = append(elems, expanded)
			})
			if failed {
				return nil
			}
			return SetTerm(elems...).SetLocation(t.Loc())
		case Object:
			cpy, err := v.Map(func(k, val *Term) (*Term, *Term, error) {
				ek := expand(k, seen)
				ev := expand(val, seen)
				if ek == nil || ev == nil {
					return nil, nil, errExpandFailed
				}
				return ek, ev, nil
			})
			if err != nil {
				return nil
			}
			return NewTerm(cpy).SetLocation(t.Loc())
		case *SetComprehension:
			// Nested captures should already have been reconstructed; leave as-is.
			return t
		case *TemplateString:
			return t
		default:
			return t
		}
	}

	return expand(term, NewVarSet())
}

type expandFailed struct{}

func (expandFailed) Error() string { return "expand failed" }

var errExpandFailed = expandFailed{}

func copyWiths(with []*With) []*With {
	if len(with) == 0 {
		return nil
	}
	out := make([]*With, len(with))
	for i := range with {
		out[i] = with[i].Copy()
	}
	return out
}

func removeDeadGeneratedBindings(body Body, consumed VarSet) Body {
	changed := true
	for changed {
		changed = false
		next := NewBody()
		for _, expr := range body {
			if !expr.IsEquality() || expr.Negated {
				next.Append(expr)
				continue
			}
			lhs, rhs := expr.Operand(0), expr.Operand(1)
			drop := false
			if v, ok := lhs.Value.(Var); ok && v.IsGenerated() {
				if consumed.Contains(v) || isTemplateStringTerm(rhs) {
					skip := map[*Expr]bool{expr: true}
					if !varUsedOutside(body, v, skip, expr) {
						// Drop consumed intermediates always; drop unused generated
						// template bindings only when another live binding of the
						// same template exists (handled in fold) OR head will take it.
						if consumed.Contains(v) {
							drop = true
						}
					}
				}
			}
			if !drop {
				if v, ok := rhs.Value.(Var); ok && v.IsGenerated() && consumed.Contains(v) {
					skip := map[*Expr]bool{expr: true}
					if !varUsedOutside(body, v, skip, expr) {
						// Equality is something = consumedVar; if something is also
						// generated/consumed-only, drop. Otherwise keep.
						if sv, ok := lhs.Value.(Var); ok && sv.IsGenerated() && !varUsedOutside(body, sv, skip, expr) {
							drop = true
						}
					}
				}
			}
			if drop {
				changed = true
				continue
			}
			next.Append(expr)
		}
		body = next
	}
	return body
}

func varUsedOutside(body Body, v Var, skip map[*Expr]bool, binding *Expr) bool {
	vis := NewVarVisitor().WithParams(VarVisitorParams{})
	for _, expr := range body {
		if skip[expr] || expr == binding {
			continue
		}
		vis = vis.Clear()
		vis.Walk(expr)
		if vis.Vars().Contains(v) {
			return true
		}
	}
	return false
}

// foldTemplateStringHeadBindings moves TemplateString values from generated
// head locals into the head when the body only exists to bind them.
func foldTemplateStringHeadBindings(rule *Rule) {
	if rule == nil || rule.Head == nil || rule.Head.Value == nil {
		return
	}
	v, ok := rule.Head.Value.Value.(Var)
	if !ok || !v.IsGenerated() {
		return
	}

	bindI := -1
	var tpl *Term
	for i, expr := range rule.Body {
		if !expr.IsEquality() || expr.Negated {
			continue
		}
		lhs, rhs := expr.Operand(0), expr.Operand(1)
		switch {
		case lhs.Equal(rule.Head.Value) && isTemplateStringTerm(rhs):
			tpl = rhs
			bindI = i
		case rhs.Equal(rule.Head.Value) && isTemplateStringTerm(lhs):
			tpl = lhs
			bindI = i
		}
	}
	if tpl == nil || bindI < 0 {
		return
	}

	skip := map[*Expr]bool{rule.Body[bindI]: true}
	if varUsedOutside(rule.Body, v, skip, rule.Body[bindI]) {
		return
	}

	rule.Head.Value = tpl
	next := NewBody()
	for i, expr := range rule.Body {
		if i == bindI {
			continue
		}
		next.Append(expr)
	}
	if len(next) == 0 {
		next = NewBody(NewExpr(BooleanTerm(true)))
	}
	rule.Body = next
}

func isVar(t *Term) bool {
	_, ok := t.Value.(Var)
	return ok
}

// templateStringOutputExpr builds an equality between a reconstructed template
// string and its output term. Variables stay on the left for residual query
// bindings; ground/other outputs put the template on the left so results read
// like `$"..." = value`.
func templateStringOutputExpr(out, tpl *Term, src *Expr) *Expr {
	var eq *Expr
	if _, ok := out.Value.(Var); ok {
		eq = Equality.Expr(out, tpl)
	} else {
		eq = Equality.Expr(tpl, out)
	}
	eq.SetLocation(src.Loc())
	eq.With = src.With
	return eq
}
