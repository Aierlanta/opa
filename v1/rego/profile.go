// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"fmt"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// EvalProfile maps each fully qualified rule path to evaluation statistics.
type EvalProfile map[string]*RuleStat

// RuleStat holds evaluation counts for a single rule path.
type RuleStat struct {
	Evals     int
	Successes int
}

// ProfileDiff describes the difference between two EvalProfile values.
type ProfileDiff struct {
	Added   map[string]*RuleStat
	Removed map[string]*RuleStat
	Changed map[string]*RuleStatDelta
}

// RuleStatDelta holds the per-field deltas between two RuleStat values
// (other minus receiver).
type RuleStatDelta struct {
	EvalsDelta     int
	SuccessesDelta int
}

// EnableRuleProfile enables or disables rule evaluation profiling on a Rego
// object. Profiling is opt-in and disabled by default.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		r.ruleProfile = yes
	}
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation.
func EvalRuleProfile(yes bool) EvalOption {
	return func(e *EvalContext) {
		e.ruleProfile = yes
	}
}

// Stat returns the RuleStat for rule, or nil if the rule is untracked.
func (p *EvalProfile) Stat(rule string) *RuleStat {
	if p == nil {
		return nil
	}
	return (*p)[rule]
}

// RulePaths returns the sorted list of tracked rule paths.
// Returns nil if the profile is nil or empty.
func (p *EvalProfile) RulePaths() []string {
	if p == nil || len(*p) == 0 {
		return nil
	}
	paths := make([]string, 0, len(*p))
	for path := range *p {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// SuccessRate returns Successes/Evals for rule.
// Returns 0 if the profile is nil, the rule is untracked, or Evals is 0.
func (p *EvalProfile) SuccessRate(rule string) float64 {
	if p == nil {
		return 0
	}
	stat := (*p)[rule]
	if stat == nil || stat.Evals == 0 {
		return 0
	}
	return float64(stat.Successes) / float64(stat.Evals)
}

// OverallSuccessRate returns the aggregate Successes/Evals across all rules.
// Returns 0 if the profile is nil or there are no evals.
func (p *EvalProfile) OverallSuccessRate() float64 {
	if p == nil {
		return 0
	}
	var evals, successes int
	for _, stat := range *p {
		if stat == nil {
			continue
		}
		evals += stat.Evals
		successes += stat.Successes
	}
	if evals == 0 {
		return 0
	}
	return float64(successes) / float64(evals)
}

// HotRules returns sorted rule paths with Evals >= minEvals.
// Returns nil if the profile is nil or no rules qualify.
func (p *EvalProfile) HotRules(minEvals int) []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range *p {
		if stat != nil && stat.Evals >= minEvals {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)
	return paths
}

// FailedRules returns sorted rule paths with Evals > 0 and Successes == 0.
// Returns nil if the profile is nil or no rules qualify.
func (p *EvalProfile) FailedRules() []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range *p {
		if stat != nil && stat.Evals > 0 && stat.Successes == 0 {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)
	return paths
}

// SucceededRules returns sorted rule paths with Successes > 0.
// Returns nil if the profile is nil or no rules qualify.
func (p *EvalProfile) SucceededRules() []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range *p {
		if stat != nil && stat.Successes > 0 {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)
	return paths
}

// Packages returns sorted unique package names derived from rule paths.
// For example, "data.authz.allow" yields "data.authz".
// Returns nil if the profile is nil or empty.
func (p *EvalProfile) Packages() []string {
	if p == nil || len(*p) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for path := range *p {
		if pkg := packageOf(path); pkg != "" {
			seen[pkg] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	pkgs := make([]string, 0, len(seen))
	for pkg := range seen {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	return pkgs
}

// FilterByPackage returns a new profile with deep-copied stats for rules whose
// package matches pkg. Returns nil if the receiver is nil.
func (p *EvalProfile) FilterByPackage(pkg string) *EvalProfile {
	if p == nil {
		return nil
	}
	out := EvalProfile{}
	for path, stat := range *p {
		if packageOf(path) != pkg {
			continue
		}
		if stat == nil {
			out[path] = nil
			continue
		}
		cpy := *stat
		out[path] = &cpy
	}
	return &out
}

// Merge combines this profile with other by summing counts.
// Returns nil when both are nil. Returns the non-nil side when one is nil.
func (p *EvalProfile) Merge(other *EvalProfile) *EvalProfile {
	if p == nil {
		return other
	}
	if other == nil {
		return p
	}
	out := EvalProfile{}
	for path, stat := range *p {
		if stat == nil {
			out[path] = nil
			continue
		}
		cpy := *stat
		out[path] = &cpy
	}
	for path, stat := range *other {
		if stat == nil {
			if _, ok := out[path]; !ok {
				out[path] = nil
			}
			continue
		}
		if existing, ok := out[path]; ok && existing != nil {
			existing.Evals += stat.Evals
			existing.Successes += stat.Successes
			continue
		}
		cpy := *stat
		out[path] = &cpy
	}
	return &out
}

// PackageStats returns aggregated RuleStat values keyed by package name.
// Returns nil if the profile is nil.
func (p *EvalProfile) PackageStats() map[string]*RuleStat {
	if p == nil {
		return nil
	}
	out := make(map[string]*RuleStat)
	for path, stat := range *p {
		if stat == nil {
			continue
		}
		pkg := packageOf(path)
		if pkg == "" {
			continue
		}
		agg, ok := out[pkg]
		if !ok {
			agg = &RuleStat{}
			out[pkg] = agg
		}
		agg.Evals += stat.Evals
		agg.Successes += stat.Successes
	}
	return out
}

// ContainsRule reports whether path is tracked in the profile.
func (p *EvalProfile) ContainsRule(path string) bool {
	if p == nil {
		return false
	}
	_, ok := (*p)[path]
	return ok
}

// Summary returns a short summary of the profile.
// A nil profile returns "profile: disabled".
func (p *EvalProfile) Summary() string {
	if p == nil {
		return "profile: disabled"
	}
	var evals, successes int
	for _, stat := range *p {
		if stat == nil {
			continue
		}
		evals += stat.Evals
		successes += stat.Successes
	}
	return fmt.Sprintf("profile: %d rules, %d evals, %d successes", len(*p), evals, successes)
}

// Equal reports whether p and other are structurally equal.
// Two nil profiles are equal.
func (p *EvalProfile) Equal(other *EvalProfile) bool {
	if p == nil || other == nil {
		return p == other
	}
	if len(*p) != len(*other) {
		return false
	}
	for path, stat := range *p {
		ostat, ok := (*other)[path]
		if !ok {
			return false
		}
		if stat == nil || ostat == nil {
			if stat != ostat {
				return false
			}
			continue
		}
		if stat.Evals != ostat.Evals || stat.Successes != ostat.Successes {
			return false
		}
	}
	return true
}

// String returns a human-readable representation of the profile.
func (p *EvalProfile) String() string {
	if p == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("Profile:\n")
	for _, path := range p.RulePaths() {
		stat := (*p)[path]
		evals, successes := 0, 0
		if stat != nil {
			evals = stat.Evals
			successes = stat.Successes
		}
		fmt.Fprintf(&b, "  %s: evals=%d successes=%d\n", path, evals, successes)
	}
	return b.String()
}

// Diff compares this profile to other and returns the differences.
// A nil receiver returns nil. Deltas are computed as other minus receiver.
func (p *EvalProfile) Diff(other *EvalProfile) *ProfileDiff {
	if p == nil {
		return nil
	}
	diff := &ProfileDiff{}

	otherMap := EvalProfile{}
	if other != nil {
		otherMap = *other
	}

	for path, ostat := range otherMap {
		stat, ok := (*p)[path]
		if !ok {
			if diff.Added == nil {
				diff.Added = make(map[string]*RuleStat)
			}
			diff.Added[path] = copyRuleStat(ostat)
			continue
		}
		se, ss := ruleStatCounts(stat)
		oe, os := ruleStatCounts(ostat)
		if se != oe || ss != os {
			if diff.Changed == nil {
				diff.Changed = make(map[string]*RuleStatDelta)
			}
			diff.Changed[path] = &RuleStatDelta{
				EvalsDelta:     oe - se,
				SuccessesDelta: os - ss,
			}
		}
	}

	for path, stat := range *p {
		if _, ok := otherMap[path]; !ok {
			if diff.Removed == nil {
				diff.Removed = make(map[string]*RuleStat)
			}
			diff.Removed[path] = copyRuleStat(stat)
		}
	}

	return diff
}

// HasChanges reports whether any field of the diff is populated.
func (d *ProfileDiff) HasChanges() bool {
	if d == nil {
		return false
	}
	return len(d.Added) > 0 || len(d.Removed) > 0 || len(d.Changed) > 0
}

// SuccessRate returns Successes/Evals for the rule stat.
// Returns 0 if the receiver is nil or Evals is 0.
func (s *RuleStat) SuccessRate() float64 {
	if s == nil || s.Evals == 0 {
		return 0
	}
	return float64(s.Successes) / float64(s.Evals)
}

// String returns a human-readable representation of the rule stat.
func (s *RuleStat) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("evals=%d successes=%d", s.Evals, s.Successes)
}

func packageOf(path string) string {
	i := strings.LastIndex(path, ".")
	if i <= 0 {
		return ""
	}
	return path[:i]
}

func copyRuleStat(s *RuleStat) *RuleStat {
	if s == nil {
		return nil
	}
	cpy := *s
	return &cpy
}

func ruleStatCounts(s *RuleStat) (evals, successes int) {
	if s == nil {
		return 0, 0
	}
	return s.Evals, s.Successes
}

func (p *EvalProfile) enter(path string) {
	if p == nil {
		return
	}
	stat := (*p)[path]
	if stat == nil {
		stat = &RuleStat{}
		(*p)[path] = stat
	}
	stat.Evals++
}

func (p *EvalProfile) success(path string) {
	if p == nil {
		return
	}
	stat := (*p)[path]
	if stat == nil {
		stat = &RuleStat{}
		(*p)[path] = stat
	}
	stat.Successes++
}

// ruleProfileTracer records rule enter/exit events into an EvalProfile.
type ruleProfileTracer struct {
	profile *EvalProfile
}

func newRuleProfileTracer() *ruleProfileTracer {
	p := EvalProfile{}
	return &ruleProfileTracer{profile: &p}
}

func (t *ruleProfileTracer) Enabled() bool {
	return t != nil && t.profile != nil
}

func (*ruleProfileTracer) Config() topdown.TraceConfig {
	return topdown.TraceConfig{PlugLocalVars: false}
}

func (t *ruleProfileTracer) TraceEvent(evt topdown.Event) {
	if t == nil || t.profile == nil {
		return
	}
	rule, ok := evt.Node.(*ast.Rule)
	if !ok || rule == nil || rule.Module == nil {
		return
	}
	path := rule.Module.Package.Path.Extend(rule.Head.Ref().GroundPrefix()).String()
	switch evt.Op {
	case topdown.EnterOp:
		t.profile.enter(path)
	case topdown.ExitOp:
		t.profile.success(path)
	}
}

func setupRuleProfile(ectx *EvalContext) *EvalProfile {
	if ectx == nil || !ectx.ruleProfile {
		return nil
	}
	tracer := newRuleProfileTracer()
	ectx.queryTracers = append(ectx.queryTracers, tracer)
	ectx.evalProfile = tracer.profile
	return tracer.profile
}

func attachEvalProfile(rs ResultSet, profile *EvalProfile) ResultSet {
	if profile == nil || len(rs) == 0 {
		return rs
	}
	for i := range rs {
		rs[i].Profile = profile
	}
	return rs
}

func withRuleProfileEvalOption(opts []EvalOption, yes bool) []EvalOption {
	return append(opts, EvalRuleProfile(yes))
}
