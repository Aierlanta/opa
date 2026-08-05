// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package rego

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// EvalProfile maps fully qualified rule paths to per-rule evaluation statistics.
// Rule evaluation profiling is collected only when OPA is built with the
// "profile" build tag and profiling is enabled via EnableRuleProfile or
// EvalRuleProfile.
type EvalProfile map[string]*RuleStat

// RuleStat holds evaluation counts for a single rule path.
type RuleStat struct {
	Evals     int
	Successes int
}

// ProfileDiff describes the difference between two EvalProfiles.
type ProfileDiff struct {
	Added   map[string]*RuleStat
	Removed map[string]*RuleStat
	Changed map[string]*RuleStatDelta
}

// RuleStatDelta holds the per-field deltas for a changed rule (other minus receiver).
type RuleStatDelta struct {
	EvalsDelta     int
	SuccessesDelta int
}

// EnableRuleProfile enables or disables rule evaluation profiling for r.
// When enabled and OPA is built with the "profile" build tag, evaluation
// results include a Profile summarizing rule entry and success counts.
// Without the "profile" build tag this option has no effect and Result.Profile
// remains nil.
func EnableRuleProfile(yes bool) func(r *Rego) {
	return func(r *Rego) {
		r.ruleProfile = yes
	}
}

// EvalRuleProfile enables or disables rule evaluation profiling for a
// Prepared Query's evaluation. Without the "profile" build tag this option
// has no effect and Result.Profile remains nil.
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
// Returns nil if the profile is empty.
func (p *EvalProfile) RulePaths() []string {
	if p == nil || len(*p) == 0 {
		return nil
	}
	paths := slices.Collect(maps.Keys(*p))
	slices.Sort(paths)
	return paths
}

// SuccessRate returns Successes/Evals for rule.
// Returns 0 if the rule is untracked or has zero evals.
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
// Returns nil if none qualify.
func (p *EvalProfile) HotRules(minEvals int) []string {
	if p == nil {
		return nil
	}
	var out []string
	for path, stat := range *p {
		if stat != nil && stat.Evals >= minEvals {
			out = append(out, path)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// FailedRules returns sorted rule paths with Evals > 0 and Successes == 0.
func (p *EvalProfile) FailedRules() []string {
	if p == nil {
		return nil
	}
	var out []string
	for path, stat := range *p {
		if stat != nil && stat.Evals > 0 && stat.Successes == 0 {
			out = append(out, path)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// SucceededRules returns sorted rule paths with Successes > 0.
func (p *EvalProfile) SucceededRules() []string {
	if p == nil {
		return nil
	}
	var out []string
	for path, stat := range *p {
		if stat != nil && stat.Successes > 0 {
			out = append(out, path)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// Packages returns sorted unique package names derived from rule paths.
// For example, "data.authz.allow" yields "data.authz".
func (p *EvalProfile) Packages() []string {
	if p == nil {
		return nil
	}
	seen := map[string]struct{}{}
	for path := range *p {
		pkg := packageOfRulePath(path)
		if pkg != "" {
			seen[pkg] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := slices.Collect(maps.Keys(seen))
	slices.Sort(out)
	return out
}

// FilterByPackage returns a new profile containing deep-copied stats for rules
// whose package matches pkg.
func (p *EvalProfile) FilterByPackage(pkg string) *EvalProfile {
	if p == nil {
		return nil
	}
	out := EvalProfile{}
	for path, stat := range *p {
		if packageOfRulePath(path) != pkg {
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

// Merge combines this profile with other by summing counts for shared rules.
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

// PackageStats returns aggregated stats keyed by package name.
func (p *EvalProfile) PackageStats() map[string]*RuleStat {
	if p == nil {
		return nil
	}
	out := map[string]*RuleStat{}
	for path, stat := range *p {
		if stat == nil {
			continue
		}
		pkg := packageOfRulePath(path)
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

// Equal reports whether p and other contain the same rule stats.
func (p *EvalProfile) Equal(other *EvalProfile) bool {
	if p == nil {
		return other == nil
	}
	if other == nil {
		return false
	}
	if len(*p) != len(*other) {
		return false
	}
	for path, stat := range *p {
		ostat, ok := (*other)[path]
		if !ok {
			return false
		}
		if !ruleStatsEqual(stat, ostat) {
			return false
		}
	}
	return true
}

// String returns a multi-line representation of the profile.
func (p *EvalProfile) String() string {
	if p == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("Profile:\n")
	for _, path := range p.RulePaths() {
		stat := (*p)[path]
		if stat == nil {
			fmt.Fprintf(&b, "  %s: evals=0 successes=0\n", path)
			continue
		}
		fmt.Fprintf(&b, "  %s: evals=%d successes=%d\n", path, stat.Evals, stat.Successes)
	}
	return b.String()
}

// Diff compares this profile to other and returns the differences.
// Deltas in Changed are computed as other minus receiver.
// A nil receiver returns nil.
func (p *EvalProfile) Diff(other *EvalProfile) *ProfileDiff {
	if p == nil {
		return nil
	}
	diff := &ProfileDiff{}
	if other == nil {
		other = &EvalProfile{}
	}

	for path, stat := range *p {
		ostat, ok := (*other)[path]
		if !ok {
			if diff.Removed == nil {
				diff.Removed = map[string]*RuleStat{}
			}
			diff.Removed[path] = copyRuleStat(stat)
			continue
		}
		if ruleStatsEqual(stat, ostat) {
			continue
		}
		if diff.Changed == nil {
			diff.Changed = map[string]*RuleStatDelta{}
		}
		var evals, successes int
		if stat != nil {
			evals = stat.Evals
			successes = stat.Successes
		}
		var oEvals, oSuccesses int
		if ostat != nil {
			oEvals = ostat.Evals
			oSuccesses = ostat.Successes
		}
		diff.Changed[path] = &RuleStatDelta{
			EvalsDelta:     oEvals - evals,
			SuccessesDelta: oSuccesses - successes,
		}
	}

	for path, ostat := range *other {
		if _, ok := (*p)[path]; ok {
			continue
		}
		if diff.Added == nil {
			diff.Added = map[string]*RuleStat{}
		}
		diff.Added[path] = copyRuleStat(ostat)
	}

	return diff
}

// HasChanges reports whether the diff contains any added, removed, or changed rules.
func (d *ProfileDiff) HasChanges() bool {
	if d == nil {
		return false
	}
	return len(d.Added) > 0 || len(d.Removed) > 0 || len(d.Changed) > 0
}

// SuccessRate returns Successes/Evals for this rule stat.
// Returns 0 if Evals is 0.
func (s *RuleStat) SuccessRate() float64 {
	if s == nil || s.Evals == 0 {
		return 0
	}
	return float64(s.Successes) / float64(s.Evals)
}

// String returns a compact representation of the rule stat.
func (s *RuleStat) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("evals=%d successes=%d", s.Evals, s.Successes)
}

func packageOfRulePath(path string) string {
	i := strings.LastIndex(path, ".")
	if i <= 0 {
		return ""
	}
	return path[:i]
}

func copyRuleStat(stat *RuleStat) *RuleStat {
	if stat == nil {
		return nil
	}
	cpy := *stat
	return &cpy
}

func ruleStatsEqual(a, b *RuleStat) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Evals == b.Evals && a.Successes == b.Successes
}
