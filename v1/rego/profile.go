// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

//go:build profile

package rego

import (
	"fmt"
	"slices"
	"strings"
)

// EvalProfile maps fully qualified rule paths to evaluation statistics.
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

// RuleStatDelta holds the delta of evaluation counts (other minus receiver).
type RuleStatDelta struct {
	EvalsDelta     int
	SuccessesDelta int
}

// Stat returns the RuleStat for rule, or nil if untracked.
func (p *EvalProfile) Stat(rule string) *RuleStat {
	if p == nil {
		return nil
	}
	return p.stats[rule]
}

// RulePaths returns sorted tracked rule paths, or nil if empty.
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

// SuccessRate returns Successes/Evals for rule, or 0 if untracked or zero evals.
func (p *EvalProfile) SuccessRate(rule string) float64 {
	if p == nil {
		return 0
	}
	s := p.stats[rule]
	if s == nil || s.Evals == 0 {
		return 0
	}
	return float64(s.Successes) / float64(s.Evals)
}

// OverallSuccessRate returns aggregate Successes/Evals across all rules.
func (p *EvalProfile) OverallSuccessRate() float64 {
	if p == nil || len(p.stats) == 0 {
		return 0
	}
	var evals, successes int
	for _, s := range p.stats {
		evals += s.Evals
		successes += s.Successes
	}
	if evals == 0 {
		return 0
	}
	return float64(successes) / float64(evals)
}

// HotRules returns sorted rules with Evals >= minEvals, or nil if none qualify.
func (p *EvalProfile) HotRules(minEvals int) []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	var paths []string
	for path, s := range p.stats {
		if s.Evals >= minEvals {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	return paths
}

// FailedRules returns sorted rules with Evals > 0 and Successes == 0.
func (p *EvalProfile) FailedRules() []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	var paths []string
	for path, s := range p.stats {
		if s.Evals > 0 && s.Successes == 0 {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	slices.Sort(paths)
	return paths
}

// SucceededRules returns sorted rules with Successes > 0.
func (p *EvalProfile) SucceededRules() []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	var paths []string
	for path, s := range p.stats {
		if s.Successes > 0 {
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
// For example, "data.authz.allow" yields "data.authz".
func (p *EvalProfile) Packages() []string {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for path := range p.stats {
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
	slices.Sort(pkgs)
	return pkgs
}

// FilterByPackage returns a new profile with deep-copied stats for matching rules.
func (p *EvalProfile) FilterByPackage(pkg string) *EvalProfile {
	if p == nil {
		return nil
	}
	out := &EvalProfile{stats: make(map[string]*RuleStat)}
	for path, s := range p.stats {
		if packageOf(path) == pkg {
			out.stats[path] = &RuleStat{Evals: s.Evals, Successes: s.Successes}
		}
	}
	return out
}

// Merge combines profiles by summing counts. Returns nil when both are nil.
// When only one side is nil, returns the non-nil side.
func (p *EvalProfile) Merge(other *EvalProfile) *EvalProfile {
	if p == nil {
		return other
	}
	if other == nil {
		return p
	}
	out := &EvalProfile{stats: make(map[string]*RuleStat, len(p.stats)+len(other.stats))}
	for path, s := range p.stats {
		out.stats[path] = &RuleStat{Evals: s.Evals, Successes: s.Successes}
	}
	for path, s := range other.stats {
		if existing := out.stats[path]; existing != nil {
			existing.Evals += s.Evals
			existing.Successes += s.Successes
		} else {
			out.stats[path] = &RuleStat{Evals: s.Evals, Successes: s.Successes}
		}
	}
	return out
}

// PackageStats returns aggregated stats per package.
func (p *EvalProfile) PackageStats() map[string]*RuleStat {
	if p == nil || len(p.stats) == 0 {
		return nil
	}
	out := make(map[string]*RuleStat)
	for path, s := range p.stats {
		pkg := packageOf(path)
		if pkg == "" {
			continue
		}
		agg := out[pkg]
		if agg == nil {
			agg = &RuleStat{}
			out[pkg] = agg
		}
		agg.Evals += s.Evals
		agg.Successes += s.Successes
	}
	return out
}

// ContainsRule reports whether path is tracked.
func (p *EvalProfile) ContainsRule(path string) bool {
	if p == nil {
		return false
	}
	_, ok := p.stats[path]
	return ok
}

// Summary returns a short summary of the profile.
func (p *EvalProfile) Summary() string {
	if p == nil {
		return "profile: disabled"
	}
	var evals, successes int
	for _, s := range p.stats {
		evals += s.Evals
		successes += s.Successes
	}
	return fmt.Sprintf("profile: %d rules, %d evals, %d successes", len(p.stats), evals, successes)
}

// Equal reports whether p and other are structurally equal.
func (p *EvalProfile) Equal(other *EvalProfile) bool {
	if p == nil {
		return other == nil
	}
	if other == nil {
		return false
	}
	if len(p.stats) != len(other.stats) {
		return false
	}
	for path, s := range p.stats {
		o := other.stats[path]
		if o == nil || s.Evals != o.Evals || s.Successes != o.Successes {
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
		s := p.stats[path]
		fmt.Fprintf(&b, "  %s: evals=%d successes=%d\n", path, s.Evals, s.Successes)
	}
	return b.String()
}

// Diff compares p to other and returns the differences.
func (p *EvalProfile) Diff(other *EvalProfile) *ProfileDiff {
	if p == nil {
		return nil
	}
	diff := &ProfileDiff{}
	otherStats := map[string]*RuleStat{}
	if other != nil {
		otherStats = other.stats
	}

	for path, s := range otherStats {
		if _, ok := p.stats[path]; !ok {
			if diff.Added == nil {
				diff.Added = make(map[string]*RuleStat)
			}
			diff.Added[path] = &RuleStat{Evals: s.Evals, Successes: s.Successes}
		}
	}
	for path, s := range p.stats {
		o, ok := otherStats[path]
		if !ok {
			if diff.Removed == nil {
				diff.Removed = make(map[string]*RuleStat)
			}
			diff.Removed[path] = &RuleStat{Evals: s.Evals, Successes: s.Successes}
			continue
		}
		if s.Evals != o.Evals || s.Successes != o.Successes {
			if diff.Changed == nil {
				diff.Changed = make(map[string]*RuleStatDelta)
			}
			diff.Changed[path] = &RuleStatDelta{
				EvalsDelta:     o.Evals - s.Evals,
				SuccessesDelta: o.Successes - s.Successes,
			}
		}
	}
	return diff
}

// HasChanges reports whether any field is populated.
func (d *ProfileDiff) HasChanges() bool {
	if d == nil {
		return false
	}
	return len(d.Added) > 0 || len(d.Removed) > 0 || len(d.Changed) > 0
}

// SuccessRate returns Successes/Evals, or 0 if Evals is 0.
func (s *RuleStat) SuccessRate() float64 {
	if s == nil || s.Evals == 0 {
		return 0
	}
	return float64(s.Successes) / float64(s.Evals)
}

// String returns a short representation of the rule stats.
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

func (p *EvalProfile) recordEnter(path string) {
	if p.stats == nil {
		p.stats = make(map[string]*RuleStat)
	}
	s := p.stats[path]
	if s == nil {
		s = &RuleStat{}
		p.stats[path] = s
	}
	s.Evals++
}

func (p *EvalProfile) recordSuccess(path string) {
	if p.stats == nil {
		p.stats = make(map[string]*RuleStat)
	}
	s := p.stats[path]
	if s == nil {
		s = &RuleStat{}
		p.stats[path] = s
	}
	s.Successes++
}
