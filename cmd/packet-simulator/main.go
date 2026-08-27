package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/capture"
)

type packetRequest struct {
	Data       string    `json:"data"`
	Encoding   string    `json:"encoding"`
	Timestamp  time.Time `json:"timestamp"`
	WireLength int       `json:"wire_length"`
}

func main() {
	baseURL := flag.String("base", "http://127.0.0.1:18334", "server base URL")
	apiKey := flag.String("api-key", "development-key", "management API key")
	path := flag.String("path", "/admin/diagnostics", "HTTP request path")
	flag.Parse()
	payload := []byte(fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: protected.example\r\nUser-Agent: nids-simulator/1.0\r\nConnection: close\r\n\r\n",
		*path,
	))
	frame, err := capture.BuildTCP(capture.TCPFrame{
		SourceMAC:       [6]byte{0x02, 0, 0, 0, 0, 1},
		DestinationMAC:  [6]byte{0x02, 0, 0, 0, 0, 2},
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		DestinationIP:   netip.MustParseAddr("198.51.100.20"),
		SourcePort:      49152,
		DestinationPort: 80,
		Sequence:        1000,
		Acknowledgment:  1,
		Flags:           0x18,
		Payload:         payload,
	})
	if err != nil {
		fail("build packet", err)
	}
	requestBody, err := json.Marshal(packetRequest{
		Data:       base64.StdEncoding.EncodeToString(frame),
		Encoding:   "base64",
		Timestamp:  time.Now().UTC(),
		WireLength: len(frame),
	})
	if err != nil {
		fail("encode request", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		*baseURL+"/v1/packets",
		bytes.NewReader(requestBody),
	)
	if err != nil {
		fail("create request", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", *apiKey)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		fail("send request", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		fail("read response", err)
	}
	fmt.Printf("status=%d\n%s", response.StatusCode, body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		os.Exit(1)
	}
}

func fail(operation string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", operation, err)
	os.Exit(1)
}
