package scanning

import (
	"fmt"

	"github.com/temporalio/deputy/internal/vulnerability"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// FilterPublished keeps findings inside the inclusive publication window.
// Findings without a valid publication date are retained and reported in a warning.
func FilterPublished(result Result, before, after *timestamppb.Timestamp) Result {
	if (before == nil && after == nil) || len(result.Findings) == 0 {
		return result
	}
	filtered := make([]vulnerability.Finding, 0, len(result.Findings))
	unknown := 0
	for _, finding := range result.Findings {
		published := result.Advisories[finding.AdvisoryID].GetPublished()
		if published == nil || published.CheckValid() != nil {
			unknown++
			filtered = append(filtered, finding)
			continue
		}
		date := published.AsTime()
		if before != nil && date.After(before.AsTime()) {
			continue
		}
		if after != nil && date.Before(after.AsTime()) {
			continue
		}
		filtered = append(filtered, finding)
	}
	result.Findings = filtered
	result.Advisories = filterAdvisories(filtered, result.Advisories)
	result.Consolidated = vulnerability.Consolidate(result.Findings, result.Advisories)
	result.Stats = vulnerability.StatsFromConsolidated(result.Consolidated, len(filtered))
	if unknown > 0 {
		result.Warnings = append(append([]string{}, result.Warnings...), fmt.Sprintf(
			"publication-date filters retained %d findings without a valid publication timestamp", unknown))
	}
	return result
}
