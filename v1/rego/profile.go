// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"fmt"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// EvalProfile maps each fully qualified rule path to evaluation statistics.
type EvalProfile struct {
	stats map[string]*RuleStat
}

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

func newEvalProfile() *EvalProfile {
	return &EvalProfile{stats: make(map[string]*RuleStat)}
}

func (p *EvalProfile) recordEval(path string) {
	if p == nil {
		return
	}
	if p.stats == nil {
		p.stats = make(map[string]*RuleStat)
	}
	stat := p.stats[path]
	if stat == nil {
		stat = &RuleStat{}
		p.stats[path] = stat
	}
	stat.Evals++
}

func (p *EvalProfile) recordSuccess(path string) {
	if p == nil {
		return
	}
	if p.stats == nil {
		p.stats = make(map[string]*RuleStat)
	}
	stat := p.stats[path]
	if stat == nil {
		stat = &RuleStat{}
		p.stats[path] = stat
	}
	stat.Successes++
}

// EnableRuleProfile enables or disables rule evaluation profiling when the
// Rego object is constructed. Profiling results are attached to each Result
// under the Profile field.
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

// Stat returns the *RuleStat for rule, or nil if the rule is untracked.
// A nil receiver returns nil.
func (p *EvalProfile) Stat(rule string) *RuleStat {
	if p == nil {
		return nil
	}
	return p.stats[rule]
}

// RulePaths returns the sorted list of tracked rule paths.
// Returns nil if the profile is empty. A nil receiver returns nil.
func (p *EvalProfile) RulePaths() []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	paths := make([]string, 0, len(p.stats))
	for path := range p.stats {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}

// SuccessRate returns Successes/Evals for rule.
// Returns 0 if the rule is untracked or has zero evals. A nil receiver returns 0.
func (p *EvalProfile) SuccessRate(rule string) float64 {
	if p == nil {
		return 0
	}
	stat := p.stats[rule]
	if stat == nil || stat.Evals == 0 {
		return 0
	}
	return float64(stat.Successes) / float64(stat.Evals)
}

// OverallSuccessRate returns the aggregate Successes/Evals across all rules.
// A nil receiver returns 0.
func (p *EvalProfile) OverallSuccessRate() float64 {
	if p == nil {
		return 0
	}
	var evals, successes int
	for _, stat := range p.stats {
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
// Returns nil if none qualify. A nil receiver returns nil.
func (p *EvalProfile) HotRules(minEvals int) []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range p.stats {
		if stat != nil && stat.Evals >= minEvals {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	return paths
}

// FailedRules returns sorted rule paths with Evals > 0 and Successes == 0.
// A nil receiver returns nil.
func (p *EvalProfile) FailedRules() []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range p.stats {
		if stat != nil && stat.Evals > 0 && stat.Successes == 0 {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	return paths
}

// SucceededRules returns sorted rule paths with Successes > 0.
// A nil receiver returns nil.
func (p *EvalProfile) SucceededRules() []string {
	if p == nil {
		return nil
	}
	var paths []string
	for path, stat := range p.stats {
		if stat != nil && stat.Successes > 0 {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	return paths
}

// Packages returns sorted unique package names derived from rule paths.
// For example, "data.authz.allow" yields "data.authz". A nil receiver returns nil.
func (p *EvalProfile) Packages() []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for path := range p.stats {
		if pkg := packageFromRulePath(path); pkg != "" {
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
	slices.Sort(pkgs)
	return pkgs
}

// FilterByPackage returns a new profile with deep-copied stats for rules whose
// package matches pkg. A nil receiver returns nil.
func (p *EvalProfile) FilterByPackage(pkg string) *EvalProfile {
	if p == nil {
		return nil
	}
	out := newEvalProfile()
	for path, stat := range p.stats {
		if packageFromRulePath(path) != pkg {
			continue
		}
		if stat == nil {
			out.stats[path] = nil
			continue
		}
		out.stats[path] = &RuleStat{Evals: stat.Evals, Successes: stat.Successes}
	}
	return out
}

// Merge combines this profile with other by summing counts for shared rules.
// Returns nil when both are nil. Returns the non-nil side when one is nil.
func (p *EvalProfile) Merge(other *EvalProfile) *EvalProfile {
	if p == nil {
		return other
	}
	if other == nil {
		return p
	}
	out := newEvalProfile()
	for path, stat := range p.stats {
		if stat == nil {
			out.stats[path] = nil
			continue
		}
		out.stats[path] = &RuleStat{Evals: stat.Evals, Successes: stat.Successes}
	}
	for path, stat := range other.stats {
		if stat == nil {
			if _, ok := out.stats[path]; !ok {
				out.stats[path] = nil
			}
			continue
		}
		existing := out.stats[path]
		if existing == nil {
			out.stats[path] = &RuleStat{Evals: stat.Evals, Successes: stat.Successes}
			continue
		}
		existing.Evals += stat.Evals
		existing.Successes += stat.Successes
	}
	return out
}

// PackageStats returns a map of aggregated *RuleStat values keyed by package.
// A nil receiver returns nil.
func (p *EvalProfile) PackageStats() map[string]*RuleStat {
	if p == nil {
		return nil
	}
	out := make(map[string]*RuleStat)
	for path, stat := range p.stats {
		if stat == nil {
			continue
		}
		pkg := packageFromRulePath(path)
		if pkg == "" {
			continue
		}
		agg := out[pkg]
		if agg == nil {
			agg = &RuleStat{}
			out[pkg] = agg
		}
		agg.Evals += stat.Evals
		agg.Successes += stat.Successes
	}
	return out
}

// ContainsRule reports whether path is tracked in the profile.
// A nil receiver returns false.
func (p *EvalProfile) ContainsRule(path string) bool {
	if p == nil {
		return false
	}
	_, ok := p.stats[path]
	return ok
}

// Summary returns a short summary of the profile.
// A nil receiver returns "profile: disabled".
func (p *EvalProfile) Summary() string {
	if p == nil {
		return "profile: disabled"
	}
	var evals, successes int
	for _, stat := range p.stats {
		if stat == nil {
			continue
		}
		evals += stat.Evals
		successes += stat.Successes
	}
	return fmt.Sprintf("profile: %d rules, %d evals, %d successes", len(p.stats), evals, successes)
}

// Equal reports whether p and other are structurally equal.
// Two nil profiles are equal. A nil receiver returns false unless other is also nil.
func (p *EvalProfile) Equal(other *EvalProfile) bool {
	if p == nil || other == nil {
		return p == other
	}
	if len(p.stats) != len(other.stats) {
		return false
	}
	for path, stat := range p.stats {
		ostat, ok := other.stats[path]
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

// String returns a multi-line representation of the profile.
// A nil receiver returns "<nil>".
func (p *EvalProfile) String() string {
	if p == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("Profile:\n")
	for _, path := range p.RulePaths() {
		stat := p.stats[path]
		evals, successes := 0, 0
		if stat != nil {
			evals = stat.Evals
			successes = stat.Successes
		}
		fmt.Fprintf(&b, "  %s: evals=%d successes=%d\n", path, evals, successes)
	}
	return b.String()
}

// Diff compares this profile to other and returns a *ProfileDiff.
// Added contains rules only in other, Removed contains rules only in the
// receiver, and Changed maps shared rules with different counts.
// Deltas are computed as other minus receiver. A nil receiver returns nil.
func (p *EvalProfile) Diff(other *EvalProfile) *ProfileDiff {
	if p == nil {
		return nil
	}
	diff := &ProfileDiff{}

	otherStats := map[string]*RuleStat{}
	if other != nil {
		otherStats = other.stats
	}

	for path, ostat := range otherStats {
		stat, ok := p.stats[path]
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

	for path, stat := range p.stats {
		if _, ok := otherStats[path]; !ok {
			if diff.Removed == nil {
				diff.Removed = make(map[string]*RuleStat)
			}
			diff.Removed[path] = copyRuleStat(stat)
		}
	}

	return diff
}

// HasChanges reports whether any field of the diff is populated.
// A nil receiver returns false.
func (d *ProfileDiff) HasChanges() bool {
	if d == nil {
		return false
	}
	return len(d.Added) > 0 || len(d.Removed) > 0 || len(d.Changed) > 0
}

// SuccessRate returns Successes/Evals for the rule statistic.
// Returns 0 if Evals is 0. A nil receiver returns 0.
func (s *RuleStat) SuccessRate() float64 {
	if s == nil || s.Evals == 0 {
		return 0
	}
	return float64(s.Successes) / float64(s.Evals)
}

// String returns "evals=N successes=N". A nil receiver returns "<nil>".
func (s *RuleStat) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("evals=%d successes=%d", s.Evals, s.Successes)
}

func packageFromRulePath(path string) string {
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

// ruleProfileTracer collects per-rule evaluation statistics during top-down
// evaluation by observing Enter and Exit events on rule nodes.
type ruleProfileTracer struct {
	profile *EvalProfile
}

func newRuleProfileTracer() *ruleProfileTracer {
	return &ruleProfileTracer{profile: newEvalProfile()}
}

func (t *ruleProfileTracer) Enabled() bool {
	return t != nil && t.profile != nil
}

func (*ruleProfileTracer) Config() topdown.TraceConfig {
	return topdown.TraceConfig{PlugLocalVars: false}
}

func (t *ruleProfileTracer) TraceEvent(event topdown.Event) {
	if t == nil || t.profile == nil {
		return
	}
	rule, ok := event.Node.(*ast.Rule)
	if !ok || rule == nil || rule.Module == nil {
		return
	}
	path := rule.Ref().GroundPrefix().String()
	switch event.Op {
	case topdown.EnterOp:
		t.profile.recordEval(path)
	case topdown.ExitOp:
		t.profile.recordSuccess(path)
	}
}
