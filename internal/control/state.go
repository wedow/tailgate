// Package control connects tailgate identities to Tailscale's coordination
// service. It owns no WireGuard device, IP stack, or packet buffers.
package control

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"go4.org/mem"
	"golang.org/x/sys/unix"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

const stateVersion = 1

// Keys are the node and discovery keys needed by the packet transport. They
// must not be logged or sent to a tenant backend.
type Keys struct {
	NodePrivate  key.NodePrivate
	DiscoPrivate key.DiscoPrivate
}

type diskState struct {
	Version        int                `json:"version"`
	TenantID       uint64             `json:"tenant_id"`
	ControlURL     string             `json:"control_url"`
	MachinePrivate key.MachinePrivate `json:"machine_private"`
	DiscoSeed      [32]byte           `json:"disco_seed"`
	Persist        persist.Persist    `json:"persist"`
}

type stateStore struct {
	mu   sync.Mutex
	path string
	lock *os.File
	s    diskState
}

// openState holds an exclusive advisory lock for the lifetime of the client.
// Concurrent gateway processes must not run the same node identity. The parent
// directory should be owned by the gateway and inaccessible to tenant code.
func openState(path string, tenantID uint64, controlURL string) (*stateStore, error) {
	if path == "" {
		return nil, errors.New("control: a persistent state path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("control: create state directory: %w", err)
	}
	fd, err := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("control: open state lock: %w", err)
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("control: identity state is already owned by another process: %w", err)
	}
	s := &stateStore{path: path, lock: lock}
	fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		s.s = diskState{
			Version: stateVersion, TenantID: tenantID, ControlURL: controlURL,
			MachinePrivate: key.NewMachine(),
			Persist:        persist.Persist{PrivateNodeKey: key.NewNode()},
		}
		if _, err := rand.Read(s.s.DiscoSeed[:]); err != nil {
			s.close()
			return nil, fmt.Errorf("control: generate discovery key: %w", err)
		}
		s.s.DiscoSeed[0] &= 248
		s.s.DiscoSeed[31] &= 127
		s.s.DiscoSeed[31] |= 64
		if err := s.saveLocked(); err != nil {
			s.close()
			return nil, err
		}
		return s, nil
	}
	if err != nil {
		s.close()
		return nil, fmt.Errorf("control: open state: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.close()
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		s.close()
		return nil, errors.New("control: state must be a regular owner-only file (mode 0600)")
	}
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&s.s); err != nil {
		s.close()
		return nil, fmt.Errorf("control: decode state: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		s.close()
		return nil, errors.New("control: state contains trailing data")
	}
	if s.s.Version != stateVersion || s.s.TenantID != tenantID || s.s.ControlURL != controlURL {
		s.close()
		return nil, errors.New("control: state version, tenant ID, or control URL does not match configuration")
	}
	if s.s.MachinePrivate.IsZero() || s.s.Persist.PrivateNodeKey.IsZero() || s.s.DiscoSeed == ([32]byte{}) {
		s.close()
		return nil, errors.New("control: state contains an empty private key")
	}
	return s, nil
}

func (s *stateStore) keys() Keys {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Keys{s.s.Persist.PrivateNodeKey, key.DiscoPrivateFromRaw32(mem.B(s.s.DiscoSeed[:]))}
}

func (s *stateStore) machine() key.MachinePrivate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.MachinePrivate
}

func (s *stateStore) persisted() persist.Persist {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.s.Persist.View().AsStruct()
}

func (s *stateStore) update(p persist.PersistView) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Equals(s.s.Persist.View()) {
		return nil
	}
	s.s.Persist = *p.AsStruct()
	return s.saveLocked()
}

func (s *stateStore) saveLocked() error {
	data, err := json.MarshalIndent(s.s, "", "  ")
	if err != nil {
		return fmt.Errorf("control: encode state: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".tailgate-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *stateStore) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close() // Closing releases flock, including across a crash.
	s.lock = nil
	return err
}
