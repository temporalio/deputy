package sbomx

import (
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/purl"
	"github.com/protobom/protobom/pkg/sbom"
)

func TestGoRuntimeSBOMIdentityMatchesGoMod(t *testing.T) {
	doc, err := buildProtobomDocument(t.Context(), nil, "", "HEAD", "test", []*extractor.Package{
		{Name: "go", Version: "1.26.4", PURLType: purl.TypeGolang},
		{Name: "stdlib", Version: "1.26.4", PURLType: purl.TypeGolang},
		{Name: "example.com/go", Version: "1.26.4", PURLType: purl.TypeGolang},
	}, nil, []string{"go"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"pkg:golang/stdlib@1.26.4":         false,
		"pkg:golang/example.com/go@1.26.4": false,
	}
	for _, node := range doc.NodeList.Nodes {
		purl := node.Identifiers[int32(sbom.SoftwareIdentifierType_PURL)]
		if purl == "" {
			continue
		}
		seen, ok := want[purl]
		if !ok || seen {
			t.Fatalf("inconsistent Go runtime SBOM identity: %s", purl)
		}
		want[purl] = true
	}
	for purl, seen := range want {
		if !seen {
			t.Errorf("missing component %s", purl)
		}
	}
}

func TestNormalizeGoRuntimePURLPreservesDetails(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"pkg:golang/go@1.26.4", "pkg:golang/stdlib@1.26.4"},
		{"pkg:golang/go@1.26.4?arch=amd64", "pkg:golang/stdlib@1.26.4?arch=amd64"},
		{"pkg:golang/stdlib@1.26.4", "pkg:golang/stdlib@1.26.4"},
		{"pkg:golang/example.com/go@1.26.4", "pkg:golang/example.com/go@1.26.4"},
		{"pkg:generic/go@1.26.4", "pkg:generic/go@1.26.4"},
	} {
		if got := normalizeGolangPURLString(tc.input, nil); got != tc.want {
			t.Errorf("normalize(%s) = %s, want %s", tc.input, got, tc.want)
		}
	}
}
