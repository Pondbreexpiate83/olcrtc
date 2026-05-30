// Package common provides shared transport utilities used across the olcrtc
// transport layer.
package common

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// UDPFrameMaxLen is the default maximum frame size for UDP-over-stream transport.
const UDPFrameMaxLen = 64 * 1024

// UDPDatagramPacket carries one UDP payload with its destination address.
type UDPDatagramPacket struct {
	Host    string
	Port    int
	Payload []byte
}

// ReadLengthPrefixed reads a 4-byte big-endian length header from r, then
// reads exactly that many payload bytes.
func ReadLengthPrefixed(r io.Reader, maxLen int) ([]byte, error) {
	if maxLen <= 0 {
		maxLen = UDPFrameMaxLen
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > uint32(maxLen) {
		return nil, errors.New("payload exceeds max length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteLengthPrefixed writes p to w prefixed by a 4-byte big-endian length header.
func WriteLengthPrefixed(w io.Writer, p []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

// EncodeUDPDatagramFrame serializes one UDP datagram as:
// [ATYP:1][ADDR...][PORT:2][PAYLOAD...]
func EncodeUDPDatagramFrame(host string, port int, payload []byte) ([]byte, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid udp port: %d", port)
	}
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		frame := make([]byte, 0, 1+4+2+len(payload))
		frame = append(frame, 1)
		frame = append(frame, ip4...)
		frame = append(frame, byte(port>>8), byte(port))
		frame = append(frame, payload...)
		return frame, nil
	}
	if ip6 := ip.To16(); ip6 != nil {
		frame := make([]byte, 0, 1+16+2+len(payload))
		frame = append(frame, 4)
		frame = append(frame, ip6...)
		frame = append(frame, byte(port>>8), byte(port))
		frame = append(frame, payload...)
		return frame, nil
	}
	if len(host) > 255 {
		return nil, errors.New("udp datagram host too long")
	}
	frame := make([]byte, 0, 1+1+len(host)+2+len(payload))
	frame = append(frame, 3, byte(len(host)))
	frame = append(frame, []byte(host)...)
	frame = append(frame, byte(port>>8), byte(port))
	frame = append(frame, payload...)
	return frame, nil
}

// DecodeUDPDatagramFrame parses [ATYP][ADDR][PORT][PAYLOAD].
func DecodeUDPDatagramFrame(frame []byte) (UDPDatagramPacket, error) {
	var pkt UDPDatagramPacket
	if len(frame) < 3 {
		return pkt, errors.New("udp datagram frame too short")
	}
	off := 0
	atyp := frame[off]
	off++
	switch atyp {
	case 1:
		if len(frame) < off+4+2 {
			return pkt, errors.New("udp ipv4 frame too short")
		}
		pkt.Host = net.IP(frame[off : off+4]).String()
		off += 4
	case 3:
		if len(frame) < off+1 {
			return pkt, errors.New("udp domain frame too short")
		}
		n := int(frame[off])
		off++
		if len(frame) < off+n+2 {
			return pkt, errors.New("udp domain frame too short")
		}
		pkt.Host = string(frame[off : off+n])
		off += n
	case 4:
		if len(frame) < off+16+2 {
			return pkt, errors.New("udp ipv6 frame too short")
		}
		pkt.Host = net.IP(frame[off : off+16]).String()
		off += 16
	default:
		return pkt, fmt.Errorf("unsupported udp atyp: %d", atyp)
	}
	pkt.Port = int(binary.BigEndian.Uint16(frame[off : off+2]))
	off += 2
	pkt.Payload = append([]byte(nil), frame[off:]...)
	return pkt, nil
}

// ReadUDPDatagramFrame reads one length-prefixed datagram frame.
func ReadUDPDatagramFrame(r io.Reader, maxLen int) (UDPDatagramPacket, error) {
	frame, err := ReadLengthPrefixed(r, maxLen)
	if err != nil {
		return UDPDatagramPacket{}, err
	}
	return DecodeUDPDatagramFrame(frame)
}

// WriteUDPDatagramPacket writes one UDP datagram packet with length prefix.
func WriteUDPDatagramPacket(w io.Writer, pkt UDPDatagramPacket) error {
	frame, err := EncodeUDPDatagramFrame(pkt.Host, pkt.Port, pkt.Payload)
	if err != nil {
		return err
	}
	return WriteLengthPrefixed(w, frame)
}

// DecodeSOCKS5UDPHeader extracts destination and payload from a SOCKS5 UDP datagram.
func DecodeSOCKS5UDPHeader(data []byte) (UDPDatagramPacket, error) {
	var pkt UDPDatagramPacket
	if len(data) < 10 {
		return pkt, errors.New("socks5 udp packet too short")
	}
	if data[2] != 0 {
		return pkt, errors.New("socks5 fragmented udp unsupported")
	}
	off := 3
	atyp := data[off]
	off++
	switch atyp {
	case 1:
		if len(data) < off+4+2 {
			return pkt, errors.New("socks5 ipv4 packet too short")
		}
		pkt.Host = net.IP(data[off : off+4]).String()
		off += 4
	case 3:
		if len(data) < off+1 {
			return pkt, errors.New("socks5 domain packet too short")
		}
		n := int(data[off])
		off++
		if len(data) < off+n+2 {
			return pkt, errors.New("socks5 domain packet truncated")
		}
		pkt.Host = string(data[off : off+n])
		off += n
	case 4:
		if len(data) < off+16+2 {
			return pkt, errors.New("socks5 ipv6 packet too short")
		}
		pkt.Host = net.IP(data[off : off+16]).String()
		off += 16
	default:
		return pkt, fmt.Errorf("unsupported socks5 udp atyp: %d", atyp)
	}
	pkt.Port = int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	pkt.Payload = append([]byte(nil), data[off:]...)
	return pkt, nil
}

// EncodeSOCKS5UDPPacket prepends a SOCKS5 UDP header for one datagram packet.
func EncodeSOCKS5UDPPacket(pkt UDPDatagramPacket) ([]byte, error) {
	frame, err := EncodeUDPDatagramFrame(pkt.Host, pkt.Port, pkt.Payload)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 3+len(frame))
	out = append(out, 0, 0, 0)
	out = append(out, frame...)
	return out, nil
}
