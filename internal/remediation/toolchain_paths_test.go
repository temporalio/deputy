package remediation

import (
	"slices"
	"testing"

	dependencyv1 "github.com/temporalio/deputy/gen/deputy/dependency/v1"
	"github.com/temporalio/deputy/internal/vulnerability"
)

func TestCommandsFromConsolidatedGoToolchainManifestPaths(t *testing.T) {
	for _, tc := range []struct {
		name        string
		paths, want []string
	}{
		{"root and nested", []string{"go.mod", "examples/plugin/go.mod"}, []string{"examples/plugin/go.mod", "go.mod"}},
		{"nested only", []string{"examples/plugin/go.mod"}, []string{"examples/plugin/go.mod"}},
		{"duplicate sources", []string{"go.mod", "go.mod", "nested/go.mod", "nested/go.mod"}, []string{"go.mod", "nested/go.mod"}},
		{"vendored source", []string{"go.mod", "node_modules/dep/go.mod"}, []string{"go.mod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := vulnerability.Consolidated{PrimaryID: "GO-2026-1234", Package: "stdlib", Version: "1.26.4", FixedVersions: []string{"1.26.6"}}
			for _, path := range tc.paths {
				finding.ManifestRefs = append(finding.ManifestRefs, dependencyv1.ManifestRef{Manager: "go", Path: path})
			}
			commands, _ := CommandsFromConsolidated([]vulnerability.Consolidated{finding})
			var paths []string
			for _, command := range commands {
				paths = append(paths, command.Path)
				if command.Command != "go get go@1.26.6" || !command.Executable || !slices.Equal(command.Vulnerabilities, []string{"GO-2026-1234"}) {
					t.Fatalf("incorrect toolchain command: %+v", command)
				}
			}
			slices.Sort(paths)
			if !slices.Equal(paths, tc.want) {
				t.Fatalf("toolchain manifest paths = %v, want %v", paths, tc.want)
			}
		})
	}
}

func TestGoModuleToolchainTargetNeverDowngrades(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fixes    []string
		resolved *vulnerability.FixVerdict
		want     string
	}{
		{"compatible shared target", []string{"1.25.2", "1.26.6"}, nil, "1.26.6"},
		{"no compatible target", []string{"1.25.2"}, nil, ""},
		{"resolved target below newer module", []string{"1.25.2", "1.26.6"}, &vulnerability.FixVerdict{Status: vulnerability.FixStatusInPlace, Version: "1.25.2"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := vulnerability.Consolidated{
				PrimaryID: "GO-2026-1234", Package: "stdlib", Version: "1.25.1",
				Versions: []string{"1.25.1", "1.26.3"}, FixedVersions: tc.fixes, Fix: tc.resolved,
				ManifestRefs: []dependencyv1.ManifestRef{{Manager: "go", Path: "go.mod"}, {Manager: "go", Path: "nested/go.mod"}},
			}
			commands, target := CommandsFromConsolidated([]vulnerability.Consolidated{finding})
			if target != tc.want || (tc.want == "" && len(commands) != 0) || (tc.want != "" && len(commands) != 2) {
				t.Fatalf("unsafe toolchain target: target=%s, commands=%+v, want %s", target, commands, tc.want)
			}
			for _, command := range commands {
				if command.TargetVersion != tc.want {
					t.Errorf("unsafe toolchain target: %+v", command)
				}
			}
		})
	}
}

func TestGoModuleToolchainPrereleaseTargets(t *testing.T) {
	for _, tc := range []struct {
		name     string
		current  string
		versions []string
		fixed    string
		want     string
	}{
		{"release candidate to stable", "1.25rc1", nil, "1.25.1", "1.25.1"},
		{"beta to stable", "1.25beta1", nil, "1.25.1", "1.25.1"},
		{"prefixed release candidate", "v1.25rc1", nil, "1.25.1", "1.25.1"},
		{"newer prerelease module", "1.25.1", []string{"1.25.1", "1.26rc1"}, "1.25.9", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := vulnerability.Consolidated{
				PrimaryID: "GO-2026-1234", Package: "stdlib", Version: tc.current,
				Versions: tc.versions, FixedVersions: []string{tc.fixed},
				ManifestRefs: []dependencyv1.ManifestRef{{Manager: "go", Path: "go.mod"}},
			}
			commands, target := CommandsFromConsolidated([]vulnerability.Consolidated{finding})
			if target != tc.want || (tc.want == "" && len(commands) != 0) || (tc.want != "" && len(commands) != 1) {
				t.Fatalf("incorrect prerelease target: target=%s, commands=%+v, want %s", target, commands, tc.want)
			}
		})
	}
}

func TestVendoredGoModuleDoesNotBlockMiseToolchainFix(t *testing.T) {
	finding := vulnerability.Consolidated{
		PrimaryID: "GO-2026-1234", Package: "stdlib", Version: "1.23.9",
		Versions: []string{"1.23.9", "1.24.3"},
		Fix:      &vulnerability.FixVerdict{Status: vulnerability.FixStatusInPlace, Version: "1.23.10"},
		ManifestRefs: []dependencyv1.ManifestRef{
			{Manager: "mise", Path: "mise.toml"},
			{Manager: "go", Path: "node_modules/dep/go.mod"},
		},
	}
	commands, target := CommandsFromConsolidated([]vulnerability.Consolidated{finding})
	if target != "1.23.10" || len(commands) != 1 || commands[0].Path != "mise.toml" || commands[0].TargetVersion != "1.23.10" {
		t.Fatalf("vendored module suppressed mise remediation: target=%s, commands=%+v", target, commands)
	}
}

func TestManagedToolchainFixSurvivesUnsafeGoModule(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		finding := vulnerability.Consolidated{
			PrimaryID: "GO-2026-1234", Package: "stdlib", Version: "1.23.9",
			Versions: []string{"1.23.9", "1.24.3"}, FixedVersions: []string{"1.23.10"},
			ManifestRefs: []dependencyv1.ManifestRef{
				{Manager: "mise", Path: "mise.toml"},
				{Manager: "go", Path: "nested/go.mod"},
			},
		}
		if resolved {
			finding.Fix = &vulnerability.FixVerdict{Status: vulnerability.FixStatusInPlace, Version: "1.23.10"}
		}
		commands, target := CommandsFromConsolidated([]vulnerability.Consolidated{finding})
		if target != "1.23.10" || len(commands) != 1 || commands[0].Command != "deputy:mise:update mise.toml go 1.23.10 1.23.9" {
			t.Fatalf("safe managed fix lost (resolved=%v): target=%s, commands=%+v", resolved, target, commands)
		}
	}
}
