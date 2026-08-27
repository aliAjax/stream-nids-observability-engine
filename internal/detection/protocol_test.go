package detection

import "testing"

func TestIdentifyHTTP(t *testing.T) {
	result := Identify(
		[]byte("GET /admin HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		50000,
		80,
	)
	if result.Protocol != "http" || result.HTTP == nil {
		t.Fatalf("unexpected result %#v", result)
	}
	if result.HTTP.Path != "/admin" || result.HTTP.Host != "example.test" {
		t.Fatalf("unexpected HTTP info %#v", result.HTTP)
	}
}

func TestIdentifyDNS(t *testing.T) {
	payload := []byte{
		0x12, 0x34, 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x04, 't', 'e', 's', 't',
		0x00, 0x00, 0x01, 0x00, 0x01,
	}
	result := Identify(payload, 53000, 53)
	if result.DNS == nil || result.DNS.QName != "example.test" {
		t.Fatalf("unexpected DNS result %#v", result)
	}
}
