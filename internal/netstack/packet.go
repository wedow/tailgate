package netstack

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var (
	ErrMalformedPacket   = errors.New("netstack: malformed IP/TCP packet")
	ErrUnsupportedPacket = errors.New("netstack: only unfragmented TCP over IPv4 without options or IPv6 without extension headers is supported")
	ErrChecksum          = errors.New("netstack: invalid packet checksum")
)

// PacketInfo describes the original, authenticated inner packet. InspectPacket
// validates checksums before translation; recomputing a checksum must never
// make a corrupted input packet appear valid to the TCP implementation.
type PacketInfo struct {
	Source, Destination netip.AddrPort
	SYN                 bool
	TCPFlags            byte
	Length              int
	version             byte
	tcpOffset           int
}

// InspectPacket validates an ordinary IPv4/IPv6 TCP packet. Trailing WireGuard
// padding is ignored according to the IP length. Fragmentation, IP options,
// IPv6 extensions, and jumbograms deliberately have no implicit fallback.
func InspectPacket(packet []byte) (PacketInfo, error) {
	var p PacketInfo
	if len(packet) == 0 {
		return p, ErrMalformedPacket
	}
	p.version = packet[0] >> 4
	var src, dst netip.Addr
	switch p.version {
	case 4:
		if len(packet) < 20 {
			return p, ErrMalformedPacket
		}
		if packet[0]&15 != 5 || packet[9] != 6 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return p, ErrUnsupportedPacket
		}
		p.tcpOffset = 20
		p.Length = int(binary.BigEndian.Uint16(packet[2:4]))
		if p.Length < 40 || p.Length > len(packet) {
			return p, ErrMalformedPacket
		}
		if finishChecksum(addChecksum(0, packet[:20])) != 0 {
			return p, ErrChecksum
		}
		src = netip.AddrFrom4([4]byte(packet[12:16]))
		dst = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 {
			return p, ErrMalformedPacket
		}
		if packet[6] != 6 {
			return p, ErrUnsupportedPacket
		}
		p.tcpOffset = 40
		p.Length = 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if p.Length < 60 || p.Length > len(packet) {
			return p, ErrMalformedPacket
		}
		src = netip.AddrFrom16([16]byte(packet[8:24]))
		dst = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return p, ErrUnsupportedPacket
	}
	tcp := packet[p.tcpOffset:p.Length]
	hlen := int(tcp[12]>>4) * 4
	if hlen < 20 || hlen > len(tcp) {
		return p, ErrMalformedPacket
	}
	if transportChecksum(src, dst, tcp) != 0 {
		return p, ErrChecksum
	}
	// Validate options once, including nonsensical MSS encodings, before any
	// state is allocated. Unknown well-formed TCP options remain transparent.
	if err := walkOptions(tcp, nil); err != nil {
		return p, err
	}
	p.Source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(tcp[:2]))
	p.Destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(tcp[2:4]))
	p.TCPFlags = tcp[13]
	p.SYN = p.TCPFlags&0x02 != 0 && p.TCPFlags&(0x10|0x04|0x01) == 0
	return p, nil
}

func walkOptions(tcp []byte, fn func(byte, []byte)) error {
	end := int(tcp[12]>>4) * 4
	for i := 20; i < end; {
		kind := tcp[i]
		if kind == 0 {
			return nil
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= end {
			return ErrMalformedPacket
		}
		n := int(tcp[i+1])
		if n < 2 || i+n > end {
			return ErrMalformedPacket
		}
		if kind == 2 && n != 4 {
			return ErrMalformedPacket
		}
		if fn != nil {
			fn(kind, tcp[i:i+n])
		}
		i += n
	}
	return nil
}

func clampMSS(tcp []byte, max uint16) {
	if tcp[13]&0x02 == 0 {
		return
	}
	_ = walkOptions(tcp, func(kind byte, option []byte) {
		if kind == 2 && binary.BigEndian.Uint16(option[2:4]) > max {
			binary.BigEndian.PutUint16(option[2:4], max)
		}
	})
}

func syntheticAddress(id uint64, server bool) netip.Addr {
	b := [16]byte{0xfd, 0x74, 0x67, 0x77}
	if server {
		b[7] = 1
	} else {
		b[7] = 2
	}
	binary.BigEndian.PutUint64(b[8:], id)
	return netip.AddrFrom16(b)
}

func syntheticID(address netip.Addr, server bool) (uint64, bool) {
	if !address.Is6() {
		return 0, false
	}
	b := address.As16()
	role := byte(2)
	if server {
		role = 1
	}
	if b[0] != 0xfd || b[1] != 0x74 || b[2] != 0x67 || b[3] != 0x77 || b[4] != 0 || b[5] != 0 || b[6] != 0 || b[7] != role {
		return 0, false
	}
	id := binary.BigEndian.Uint64(b[8:])
	return id, id != 0
}

func translateInbound(packet []byte, info PacketInfo, id uint64, mtu uint32) []byte {
	src, dst := syntheticAddress(id, false), syntheticAddress(id, true)
	out := make([]byte, 40+info.Length-info.tcpOffset)
	out[0], out[6], out[7] = 0x60, 6, 64
	trafficClass := packet[1]
	if info.version == 6 {
		trafficClass = (packet[0]&15)<<4 | packet[1]>>4
	}
	out[0] |= trafficClass >> 4
	out[1] = trafficClass << 4
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	s, d := src.As16(), dst.As16()
	copy(out[8:24], s[:])
	copy(out[24:40], d[:])
	copy(out[40:], packet[info.tcpOffset:info.Length])
	clampMSS(out[40:], uint16(mtu-60))
	out[56], out[57] = 0, 0
	binary.BigEndian.PutUint16(out[56:58], transportChecksum(src, dst, out[40:]))
	return out
}

func translateOutbound(packet []byte, flow Flow, mtu uint32) ([]byte, error) {
	if len(packet) < 60 || packet[0]>>4 != 6 || packet[6] != 6 {
		return nil, ErrMalformedPacket
	}
	length := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if length > len(packet) || length < 60 {
		return nil, ErrMalformedPacket
	}
	segment := packet[40:length]
	if int(segment[12]>>4)*4 < 20 || int(segment[12]>>4)*4 > len(segment) {
		return nil, ErrMalformedPacket
	}
	src, dst := flow.Destination.Addr(), flow.Source.Addr()
	headerSize := 40
	if src.Is4() {
		headerSize = 20
	}
	out := make([]byte, headerSize+len(segment))
	if len(out) > int(mtu) {
		return nil, ErrMalformedPacket
	}
	if src.Is4() {
		out[0], out[8], out[9] = 0x45, 64, 6
		out[1] = (packet[0]&15)<<4 | packet[1]>>4
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		binary.BigEndian.PutUint16(out[6:8], 0x4000) // DF: no IP fragmentation in this package.
		s, d := src.As4(), dst.As4()
		copy(out[12:16], s[:])
		copy(out[16:20], d[:])
		binary.BigEndian.PutUint16(out[10:12], finishChecksum(addChecksum(0, out[:20])))
	} else {
		out[0], out[6], out[7] = 0x60, 6, 64
		out[0] |= packet[0] & 15
		out[1] = packet[1] & 0xf0
		binary.BigEndian.PutUint16(out[4:6], uint16(len(segment)))
		s, d := src.As16(), dst.As16()
		copy(out[8:24], s[:])
		copy(out[24:40], d[:])
	}
	copy(out[headerSize:], segment)
	tcp := out[headerSize:]
	clampMSS(tcp, uint16(mtu-60))
	tcp[16], tcp[17] = 0, 0
	binary.BigEndian.PutUint16(tcp[16:18], transportChecksum(src, dst, tcp))
	return out, nil
}

func addChecksum(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func transportChecksum(src, dst netip.Addr, segment []byte) uint16 {
	var sum uint32
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		sum = addChecksum(sum, s[:])
		sum = addChecksum(sum, d[:])
	} else {
		s, d := src.As16(), dst.As16()
		sum = addChecksum(sum, s[:])
		sum = addChecksum(sum, d[:])
	}
	sum += uint32(len(segment)) + 6
	return finishChecksum(addChecksum(sum, segment))
}
