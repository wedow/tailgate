package wireguard

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	wgdevice "github.com/tailscale/wireguard-go/device"
)

// channelBind lets testing/synctest advance the unmodified reference device's
// timers. The separate real-UDP interoperability test covers socket delivery.
type channelBind struct {
	mu       sync.Mutex
	done     chan struct{}
	incoming chan []byte
	outgoing chan []byte
}

func (*channelBind) BatchSize() int       { return 1 }
func (*channelBind) SetMark(uint32) error { return nil }
func (*channelBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	return (&plainUDPBind{}).ParseEndpoint(s)
}
func (b *channelBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	done := make(chan struct{})
	b.done = done
	endpoint, _ := b.ParseEndpoint("127.0.0.1:12345")
	recv := func(slab []byte, packets []wgconn.ReceivedPacket) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-b.incoming:
			n := copy(slab, p)
			packets[0] = wgconn.ReceivedPacket{Size: n, Endpoint: endpoint}
			return 1, nil
		}
	}
	return []wgconn.ReceiveFunc{recv}, 12346, nil
}
func (b *channelBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}
func (b *channelBind) Send(packets [][]byte, _ wgconn.Endpoint, offset int) error {
	b.mu.Lock()
	done := b.done
	b.mu.Unlock()
	if done == nil {
		return net.ErrClosed
	}
	for _, p := range packets {
		select {
		case <-done:
			return net.ErrClosed
		case b.outgoing <- bytes.Clone(p[offset:]):
		}
	}
	return nil
}

func TestReferenceInitiatorRekeysFromQuietConnectionKeepalives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c, _ := fixture(t, Config{})
		bind := &channelBind{incoming: make(chan []byte, 16), outgoing: make(chan []byte, 16)}
		tun := newFakeTUN()
		device := wgdevice.NewDevice(tun, bind, wgdevice.NewLogger(wgdevice.LogLevelError, "rekey: "))
		defer device.Close()
		config := fmt.Sprintf("private_key=%x\nreplace_peers=true\npublic_key=%x\nendpoint=127.0.0.1:12345\nallowed_ip=100.64.0.1/32\n", c.private, c.remote)
		if err := device.IpcSet(config); err != nil {
			t.Fatal(err)
		}
		if err := device.Up(); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		defer close(stop)
		incomingPlain := make(chan []byte, 4)
		errors := make(chan error, 4)
		var route atomic.Uint32
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case packet := <-bind.outgoing:
					result, err := e.Handle(1, packet, time.Now())
					if err != nil {
						errors <- err
						return
					}
					if len(result.Reply) > 0 {
						bind.incoming <- result.Reply
					} else if result.SessionID != 0 {
						route.Store(result.SessionID)
					}
					if len(result.Plaintext) > 0 {
						incomingPlain <- result.Plaintext
					}
				case now := <-ticker.C:
					e.Expire(now)
					if id := route.Load(); id != 0 {
						packet, err := e.Encrypt(id, nil, now)
						if err != nil {
							errors <- err
							return
						}
						bind.incoming <- packet
					}
				}
			}
		}()
		request := ipPacket("100.64.0.2", "100.64.0.1", []byte("open quiet stream"))
		tun.input <- request
		select {
		case got := <-incomingPlain:
			if !bytes.Equal(got, request) {
				t.Fatal("bad initial request")
			}
		case err := <-errors:
			t.Fatal(err)
		case <-time.After(10 * time.Second):
			t.Fatal("initial handshake did not complete")
		}
		// No further application data or client persistent-keepalive setting.
		// Only the responder's empty ten-second transport keepalives can make
		// the reference initiator refresh its keys before they expire at180s.
		time.Sleep(200 * time.Second)
		synctest.Wait()
		select {
		case err := <-errors:
			t.Fatal(err)
		default:
		}
		if stats := e.Stats(); stats.Handshakes < 2 || stats.Sessions != 1 {
			t.Fatalf("reference initiator failed to rekey and retire previous key: %+v", stats)
		}
		response := ipPacket("100.64.0.1", "100.64.0.2", []byte("event after long silence"))
		packet, err := e.Encrypt(route.Load(), response, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		bind.incoming <- packet
		select {
		case got := <-tun.output:
			if !bytes.Equal(got, response) {
				t.Fatal("bad response after key expiry boundary")
			}
		case <-time.After(time.Second):
			t.Fatal("reference initiator did not decrypt delayed response")
		}
	})
}
