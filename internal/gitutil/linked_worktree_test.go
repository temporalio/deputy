package gitutil_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/temporalio/deputy/internal/gitutil"
	"github.com/temporalio/deputy/internal/repository"
)

func TestLinkedWorktreeReferences(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required to create a linked worktree")
	}
	root := t.TempDir()
	main := filepath.Join(root, "main")
	linked := filepath.Join(root, "linked")
	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	run(root, "init", "--initial-branch=main", main)
	run(main, "config", "user.name", "Test")
	run(main, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(main, "go.mod"), []byte("module example.com/test\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(main, "add", ".")
	run(main, "-c", "commit.gpgsign=false", "commit", "-m", "initial")
	baseHash := run(main, "rev-parse", "HEAD")
	run(main, "update-ref", "refs/remotes/origin/main", baseHash)
	run(main, "tag", "base")
	run(main, "worktree", "add", "-b", "linked", linked)
	if err := os.WriteFile(filepath.Join(linked, "requirements.txt"), []byte("requests==2.31.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(linked, "add", ".")
	run(linked, "-c", "commit.gpgsign=false", "commit", "-m", "add dependency")
	wantHead := run(linked, "rev-parse", "HEAD")
	for _, state := range []string{"branch", "detached"} {
		if state == "detached" {
			run(linked, "checkout", "--detach")
		}
		t.Run(state, func(t *testing.T) {
			for _, baseRef := range []string{"HEAD~1", "main", "origin/main", "base", baseHash} {
				base, target, err := gitutil.ParseReferences(linked, []string{baseRef, "HEAD"}, nil)
				if err != nil {
					t.Fatalf("%s: %v", baseRef, err)
				}
				changed, err := gitutil.CheckFilesChanged(linked, base, target)
				if err != nil {
					t.Fatalf("%s: %v", baseRef, err)
				}
				if len(changed) != 1 || changed[0] != "requirements.txt" {
					t.Fatalf("%s: unexpected changes: %v", baseRef, changed)
				}
			}
			source, err := repository.Open(linked)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			head, err := source.Repo.Head()
			if err != nil {
				t.Fatal(err)
			}
			if head.Hash().String() != wantHead {
				t.Fatalf("opened main checkout instead of worktree: %s", head.Hash())
			}
			if source.RootPath() != linked {
				t.Fatalf("wrong workspace: %s", source.RootPath())
			}
		})
	}
}
