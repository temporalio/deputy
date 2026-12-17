package sbomx

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/purl"
	"github.com/temporalio/deputy/internal/repository/workspace"
)

func TestGoModuleComponentNamesPreserveDeclaredPaths(t *testing.T) {
	ws := workspace.NewMemory()
	defer ws.Close()
	packages := []*extractor.Package{
		{Name: "github.com/Masterminds/sprig/v3", Version: "3.3.0", PURLType: purl.TypeGolang},
		{Name: "example.com/first/v2", Version: "2.0.0", PURLType: purl.TypeGolang},
		{Name: "example.com/second/v2", Version: "2.0.0", PURLType: purl.TypeGolang},
		{Name: "@scope/package", Version: "1.0.0", PURLType: purl.TypeNPM},
	}
	doc, err := buildProtobomDocument(t.Context(), ws, "", "HEAD", "test", packages, nil, []string{"go", "npm"})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := WriteCycloneDXJSON(doc, &output); err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Name string `json:"name"`
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(output.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"pkg:golang/github.com/masterminds/sprig/v3@3.3.0": "github.com/Masterminds/sprig/v3",
		"pkg:golang/example.com/first/v2@2.0.0":            "example.com/first/v2",
		"pkg:golang/example.com/second/v2@2.0.0":           "example.com/second/v2",
		"pkg:npm/%40scope/package@1.0.0":                   "package",
	}
	if len(bom.Components) != len(want) {
		t.Fatalf("components = %d, want %d", len(bom.Components), len(want))
	}
	for _, component := range bom.Components {
		if name, ok := want[component.PURL]; !ok || component.Name != name {
			t.Errorf("component name lost: purl=%s, name=%s, want=%s", component.PURL, component.Name, name)
		}
	}
}
