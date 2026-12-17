package cmd

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	dependencyv1 "github.com/temporalio/deputy/gen/deputy/dependency/v1"
	"github.com/temporalio/deputy/internal/remediation"
	"github.com/temporalio/deputy/internal/vulnerability"
)

func TestApplyNestedGoToolchainPlan(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is required to apply the toolchain plan")
	}
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOPROXY", "off")
	for _, tc := range []struct {
		name     string
		versions []string
		fixes    []string
	}{
		{"same branch", []string{"1.26.4", "1.26.4"}, []string{"1.26.6"}},
		{"mixed branches", []string{"1.25.1", "1.26.3"}, []string{"1.25.2", "1.26.6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			paths := []string{"go.mod", "nested/go.mod"}
			finding := vulnerability.Consolidated{PrimaryID: "GO-2026-1234", Package: "stdlib", Version: tc.versions[0], Versions: tc.versions, FixedVersions: tc.fixes}
			for i, path := range paths {
				fullPath := filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(fullPath, []byte("module example.com/test\n\ngo "+tc.versions[i]+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				finding.ManifestRefs = append(finding.ManifestRefs, dependencyv1.ManifestRef{Manager: "go", Path: path})
			}
			commands, _ := remediation.CommandsFromConsolidated([]vulnerability.Consolidated{finding})
			if err := applyRemediationCommands(t.Context(), root, commands, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			for _, path := range paths {
				contents, err := os.ReadFile(filepath.Join(root, path))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(contents), "go 1.26.6") {
					t.Errorf("module was not upgraded: %s\n%s", path, contents)
				}
			}

		})
	}
}
