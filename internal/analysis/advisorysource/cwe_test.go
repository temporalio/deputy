package advisorysource

import (
	"context"
	"slices"
	"testing"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	dependencyv1 "github.com/temporalio/deputy/gen/deputy/dependency/v1"
	vulnerabilityv1 "github.com/temporalio/deputy/gen/deputy/vulnerability/v1"
	"github.com/temporalio/deputy/internal/cache/disk"
	"google.golang.org/protobuf/types/known/structpb"
	"osv.dev/bindings/go/api"
)

type cweAdvisoryClient struct {
	record *osvschema.Vulnerability
}

func (c *cweAdvisoryClient) QueryBatch(_ context.Context, _ []*api.Query) (*api.BatchVulnerabilityList, error) {
	return &api.BatchVulnerabilityList{Results: []*api.VulnerabilityList{{
		Vulns: []*osvschema.Vulnerability{{Id: c.record.Id}},
	}}}, nil
}

func (c *cweAdvisoryClient) GetVulnByID(_ context.Context, _ string) (*osvschema.Vulnerability, error) {
	return c.record, nil
}

func TestOSVSourceClassifiesEmbeddedMalware(t *testing.T) {
	for _, tc := range []struct {
		name, id, version, cwe string
		want                   vulnerabilityv1.FindingKind
	}{
		{"rc", "GHSA-g2q5-5433-rhrf", "1.2.9", "CWE-506", vulnerabilityv1.FindingKind_FINDING_KIND_MALWARE},
		{"coa", "GHSA-73qr-pfmq-6rp8", "2.0.3", "CWE-506", vulnerabilityv1.FindingKind_FINDING_KIND_MALWARE},
		{"ordinary", "GHSA-test", "1.0.0", "CWE-79", vulnerabilityv1.FindingKind_FINDING_KIND_VULNERABILITY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(disk.SetBaseDirForTest(t.TempDir()))
			db, err := structpb.NewStruct(map[string]any{"cwe_ids": []any{tc.cwe}})
			if err != nil {
				t.Fatal(err)
			}
			record := &osvschema.Vulnerability{
				Id: tc.id, DatabaseSpecific: db,
				Affected: []*osvschema.Affected{{
					Package:  &osvschema.Package{Name: tc.name, Ecosystem: "npm"},
					Versions: []string{tc.version},
				}},
			}
			result, err := NewOSVSource(&cweAdvisoryClient{record: record}).Query(t.Context(), []*dependencyv1.Package{{
				Name: tc.name, Version: tc.version, Ecosystem: "npm",
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Findings) != 1 {
				t.Fatalf("expected one finding, got %d", len(result.Findings))
			}
			advisory := result.Advisories[tc.id]
			if !slices.Equal(advisory.GetCwes(), []string{tc.cwe}) {
				t.Errorf("CWEs lost in query conversion: %v", advisory.GetCwes())
			}
			if advisory.GetKind() != tc.want {
				t.Errorf("kind = %v, want %v", advisory.GetKind(), tc.want)
			}
		})
	}
}
