package common

import (
	"bytes"
	"net"
	"testing"
)

func TestUDPDatagramFrameRoundTripIPv4(t *testing.T) {
	payload := []byte("hello")
	frame, err := EncodeUDPDatagramFrame("1.2.3.4", 5353, payload)
	if err != nil {
		t.Fatalf("EncodeUDPDatagramFrame() error = %v", err)
	}
	pkt, err := DecodeUDPDatagramFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUDPDatagramFrame() error = %v", err)
	}
	if pkt.Host != "1.2.3.4" {
		t.Fatalf("Host = %q, want 1.2.3.4", pkt.Host)
	}
	if pkt.Port != 5353 {
		t.Fatalf("Port = %d, want 5353", pkt.Port)
	}
	if !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("Payload = %q, want %q", pkt.Payload, payload)
	}
}

func TestUDPDatagramFrameRoundTripDomain(t *testing.T) {
	payload := []byte{1, 2, 3}
	frame, err := EncodeUDPDatagramFrame("example.com", 443, payload)
	if err != nil {
		t.Fatalf("EncodeUDPDatagramFrame() error = %v", err)
	}
	pkt, err := DecodeUDPDatagramFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUDPDatagramFrame() error = %v", err)
	}
	if pkt.Host != "example.com" || pkt.Port != 443 || !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("decoded = %+v payload=%v", pkt, pkt.Payload)
	}
}

func TestUDPDatagramFrameRoundTripIPv6(t *testing.T) {
	payload := []byte("ipv6")
	host := net.ParseIP("2001:db8::1").String()
	frame, err := EncodeUDPDatagramFrame(host, 9999, payload)
	if err != nil {
		t.Fatalf("EncodeUDPDatagramFrame() error = %v", err)
	}
	pkt, err := DecodeUDPDatagramFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUDPDatagramFrame() error = %v", err)
	}
	if pkt.Host != host || pkt.Port != 9999 || !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("decoded = %+v payload=%v", pkt, pkt.Payload)
	}
}

func TestUDPDatagramFrameRejectsInvalid(t *testing.T) {
	if _, err := DecodeUDPDatagramFrame(nil); err == nil {
		t.Fatal("DecodeUDPDatagramFrame(nil) unexpectedly succeeded")
	}
	if _, err := EncodeUDPDatagramFrame(string(make([]byte, 256)), 1, nil); err == nil {
		t.Fatal("EncodeUDPDatagramFrame() unexpectedly accepted overlong domain")
	}
}
