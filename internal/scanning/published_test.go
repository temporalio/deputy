package scanning

import (
	"slices"
	"strings"
	"testing"
	"time"

	vulnerabilityv1 "github.com/temporalio/deputy/gen/deputy/vulnerability/v1"
	"github.com/temporalio/deputy/internal/dependency"
	"github.com/temporalio/deputy/internal/vulnerability"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFilterPublished(t *testing.T) {
	date := func(year int) *timestamppb.Timestamp {
		return timestamppb.New(time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC))
	}
	for _, tc := range []struct {
		name          string
		before, after *timestamppb.Timestamp
		want          []string
	}{
		{"no filters", nil, nil, []string{"old", "new", "missing", "invalid"}},
		{"before", date(2026), nil, []string{"old", "missing", "invalid"}},
		{"after", nil, date(2027), []string{"new", "missing", "invalid"}},
		{"inclusive window", date(2026), date(2026), []string{"old", "missing", "invalid"}},
		{"future", nil, date(2030), []string{"missing", "invalid"}},
		{"past", date(2000), nil, []string{"missing", "invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := Result{
				Advisories: map[string]*vulnerabilityv1.Advisory{
					"old":     {Id: "old", Published: date(2026)},
					"new":     {Id: "new", Published: date(2027)},
					"missing": {Id: "missing"},
					"invalid": {Id: "invalid", Published: &timestamppb.Timestamp{Seconds: 1 << 60}},
				},
				Warnings: []string{"existing warning"}, PackagesScanned: 12,
			}
			for _, id := range []string{"old", "new", "missing", "invalid"} {
				result.Findings = append(result.Findings, vulnerability.Finding{
					AdvisoryID: id, Dependency: dependency.ID{Name: id, Ecosystem: "npm"}, Version: "1.0.0", Affected: true,
				})
			}
			result.Consolidated = vulnerability.Consolidate(result.Findings, result.Advisories)
			result.Stats = vulnerability.StatsFromConsolidated(result.Consolidated, len(result.Findings))
			got := FilterPublished(result, tc.before, tc.after)
			ids := make([]string, 0, len(got.Findings))
			for _, f := range got.Findings {
				ids = append(ids, f.AdvisoryID)
			}
			if !slices.Equal(ids, tc.want) {
				t.Fatalf("findings = %v, want %v", ids, tc.want)
			}
			if len(got.Advisories) != len(tc.want) || int(got.Stats.GetTotal()) != len(tc.want) || len(got.Consolidated) != len(tc.want) {
				t.Fatalf("stale result: advisories=%d, stats=%v, consolidated=%d", len(got.Advisories), got.Stats, len(got.Consolidated))
			}
			if got.PackagesScanned != 12 || got.Warnings[0] != "existing warning" {
				t.Fatal("scan metadata lost")
			}
			if tc.before != nil || tc.after != nil {
				if len(got.Warnings) != 2 || !strings.Contains(got.Warnings[1], "2 findings") {
					t.Fatalf("missing undated warning: %v", got.Warnings)
				}
			}
			if len(result.Findings) != 4 || len(result.Advisories) != 4 || len(result.Warnings) != 1 {
				t.Fatal("input result mutated")
			}
		})
	}
}
