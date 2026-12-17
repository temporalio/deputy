package sbomx

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/protobom/protobom/pkg/sbom"
)

func TestWriteCycloneDXLicenseChoices(t *testing.T) {
	for _, tc := range []struct {
		license string
		want    map[string]any
	}{
		{"MIT", map[string]any{"license": map[string]any{"id": "MIT"}}},
		{"MPL-2.0 AND MIT", map[string]any{"expression": "MPL-2.0 AND MIT"}},
		{"MIT AND BSD-2-Clause AND GPL-2.0-or-later", map[string]any{"expression": "MIT AND BSD-2-Clause AND GPL-2.0-or-later"}},
		{"Public-Domain", map[string]any{"license": map[string]any{"name": "Public-Domain"}}},
	} {
		t.Run(tc.license, func(t *testing.T) {
			doc := sbom.NewDocument()
			doc.NodeList.RootElements = []string{"root"}
			doc.NodeList.Nodes = []*sbom.Node{{Id: "root", Name: "test-root", Type: sbom.Node_PACKAGE}, {
				Id: "component", Name: "test-package", Type: sbom.Node_PACKAGE,
				Version: "1.0.0", Licenses: []string{tc.license},
			}}
			doc.NodeList.Edges = []*sbom.Edge{{Type: sbom.Edge_dependsOn, From: "root", To: []string{"component"}}}
			var output bytes.Buffer
			if err := WriteCycloneDXJSON(doc, &output); err != nil {
				t.Fatal(err)
			}
			var bom struct {
				Components []struct {
					Licenses []map[string]any `json:"licenses"`
				} `json:"components"`
			}
			if err := json.Unmarshal(output.Bytes(), &bom); err != nil {
				t.Fatal(err)
			}
			if len(bom.Components) != 1 || len(bom.Components[0].Licenses) != 1 {
				t.Fatalf("missing license choice: %s", output.String())
			}
			if got := bom.Components[0].Licenses[0]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("invalid CycloneDX license choice: got %v, want %v", got, tc.want)
			}
			roundTrip, err := ReadCycloneDX(output.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if len(roundTrip.NodeList.Nodes) != 1 || !reflect.DeepEqual(roundTrip.NodeList.Nodes[0].Licenses, []string{tc.license}) {
				t.Fatalf("license lost on read: %v", roundTrip.NodeList)
			}
		})
	}
}
