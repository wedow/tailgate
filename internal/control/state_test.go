package control

import (
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/types/key"
)

func TestStatePersistenceOwnershipAndBinding(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tenant.json")
	s, err := openState(p, 17, "https://control.example")
	if err != nil {
		t.Fatal(err)
	}
	old := s.keys()
	machine := s.machine()
	if old.NodePrivate.IsZero() || old.DiscoPrivate.IsZero() {
		t.Fatal("empty initial keys")
	}
	if _, err := openState(p, 17, "https://control.example"); err == nil {
		t.Fatal("concurrent identity ownership accepted")
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("state mode %o", info.Mode().Perm())
	}
	pp := s.persisted()
	pp.PrivateNodeKey = key.NewNode()
	pp.UserProfile.LoginName = "alice@example.com"
	if err := s.update(pp.View()); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openState(p, 18, "https://control.example"); err == nil {
		t.Fatal("cross-tenant state reuse accepted")
	}
	if _, err := openState(p, 17, "https://different.example"); err == nil {
		t.Fatal("cross-control-server state reuse accepted")
	}
	s, err = openState(p, 17, "https://control.example")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if !s.keys().NodePrivate.Equal(pp.PrivateNodeKey) {
		t.Fatal("node rotation was not persisted")
	}
	if !s.keys().DiscoPrivate.Equal(old.DiscoPrivate) || !s.machine().Equal(machine) {
		t.Fatal("stable keys changed")
	}
	if s.persisted().UserProfile.LoginName != "alice@example.com" {
		t.Fatal("profile lost")
	}
}

func TestStateRejectsUnsafeFiles(t *testing.T) {
	tests := []string{"permissions", "symlink", "lock-symlink", "corrupt", "trailing", "zero-key"}
	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "tenant.json")
			s, err := openState(p, 17, "https://control.example")
			if err != nil {
				t.Fatal(err)
			}
			s.close()
			switch name {
			case "permissions":
				if err := os.Chmod(p, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(p, p+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+".real", p); err != nil {
					t.Fatal(err)
				}
			case "lock-symlink":
				if err := os.Remove(p + ".lock"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p, p+".lock"); err != nil {
					t.Fatal(err)
				}
			case "corrupt":
				if err := os.WriteFile(p, []byte("{\"version\":"), 0600); err != nil {
					t.Fatal(err)
				}
			case "trailing":
				f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					t.Fatal(err)
				}
				f.WriteString("{}")
				f.Close()
			case "zero-key":
				s.s.MachinePrivate = key.MachinePrivate{}
				if err := s.saveLocked(); err != nil {
					t.Fatal(err)
				}
			}
			if s, err := openState(p, 17, "https://control.example"); err == nil {
				s.close()
				t.Fatal("unsafe state accepted")
			}
		})
	}
}
