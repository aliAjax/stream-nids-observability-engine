package detection

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type Application struct {
	Protocol string    `json:"protocol"`
	HTTP     *HTTPInfo `json:"http,omitempty"`
	TLS      *TLSInfo  `json:"tls,omitempty"`
	DNS      *DNSInfo  `json:"dns,omitempty"`
	SSH      *SSHInfo  `json:"ssh,omitempty"`
}
type HTTPInfo struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Host    string            `json:"host,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}
type TLSInfo struct {
	Version      uint16 `json:"version"`
	ServerName   string `json:"server_name,omitempty"`
	CipherSuites int    `json:"cipher_suites"`
	Extensions   int    `json:"extensions"`
}
type DNSInfo struct {
	ID        uint16 `json:"id"`
	Query     bool   `json:"query"`
	Opcode    uint8  `json:"opcode"`
	RCode     uint8  `json:"rcode"`
	QName     string `json:"qname,omitempty"`
	QType     uint16 `json:"qtype,omitempty"`
	Questions uint16 `json:"questions"`
	Answers   uint16 `json:"answers"`
}
type SSHInfo struct {
	ProtocolVersion string `json:"protocol_version"`
	Software        string `json:"software"`
	Comment         string `json:"comment,omitempty"`
}

func Identify(payload []byte, sourcePort, destinationPort uint16) Application {
	if h, ok := parseHTTP(payload); ok {
		return Application{Protocol: "http", HTTP: &h}
	}
	if t, ok := parseTLSClientHello(payload); ok {
		return Application{Protocol: "tls", TLS: &t}
	}
	if sourcePort == 53 || destinationPort == 53 {
		if d, ok := parseDNS(payload); ok {
			return Application{Protocol: "dns", DNS: &d}
		}
	}
	if s, ok := parseSSH(payload); ok {
		return Application{Protocol: "ssh", SSH: &s}
	}
	return Application{Protocol: "unknown"}
}
func parseHTTP(data []byte) (HTTPInfo, bool) {
	if len(data) < 8 {
		return HTTPInfo{}, false
	}
	text := string(data)
	end := strings.Index(text, "\r\n\r\n")
	if end < 0 || end > 32768 {
		return HTTPInfo{}, false
	}
	lines := strings.Split(text[:end], "\r\n")
	if len(lines) == 0 {
		return HTTPInfo{}, false
	}
	info := HTTPInfo{Headers: map[string]string{}}
	parts := strings.Fields(lines[0])
	if len(parts) == 3 && strings.HasPrefix(parts[2], "HTTP/") {
		info.Method = parts[0]
		info.Path = parts[1]
	} else if len(parts) >= 2 && strings.HasPrefix(parts[0], "HTTP/") {
		info.Status, _ = strconv.Atoi(parts[1])
	} else {
		return HTTPInfo{}, false
	}
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "host" || key == "content-type" || key == "user-agent" {
			info.Headers[key] = strings.TrimSpace(value)
		}
	}
	info.Host = info.Headers["host"]
	return info, true
}
func parseTLSClientHello(data []byte) (TLSInfo, bool) {
	if len(data) < 9 || data[0] != 22 {
		return TLSInfo{}, false
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen+5 > len(data) || data[5] != 1 {
		return TLSInfo{}, false
	}
	handshakeLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if handshakeLen+9 > len(data) || handshakeLen < 40 {
		return TLSInfo{}, false
	}
	pos := 9
	info := TLSInfo{Version: binary.BigEndian.Uint16(data[pos : pos+2])}
	pos += 2 + 32
	if pos >= len(data) {
		return TLSInfo{}, false
	}
	sessionLen := int(data[pos])
	pos++
	if pos+sessionLen+2 > len(data) {
		return TLSInfo{}, false
	}
	pos += sessionLen
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if cipherLen%2 != 0 || pos+cipherLen+1 > len(data) {
		return TLSInfo{}, false
	}
	info.CipherSuites = cipherLen / 2
	pos += cipherLen
	compressionLen := int(data[pos])
	pos++
	if pos+compressionLen+2 > len(data) {
		return info, true
	}
	pos += compressionLen
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	end := pos + extensionsLen
	if end > len(data) {
		return TLSInfo{}, false
	}
	for pos+4 <= end {
		kind := binary.BigEndian.Uint16(data[pos : pos+2])
		length := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+length > end {
			return TLSInfo{}, false
		}
		info.Extensions++
		if kind == 0 && length >= 5 {
			block := data[pos : pos+length]
			nameLen := int(binary.BigEndian.Uint16(block[3:5]))
			if 5+nameLen <= len(block) {
				info.ServerName = string(block[5 : 5+nameLen])
			}
		}
		pos += length
	}
	return info, true
}
func parseDNS(data []byte) (DNSInfo, bool) {
	if len(data) < 12 {
		return DNSInfo{}, false
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	info := DNSInfo{ID: binary.BigEndian.Uint16(data[:2]), Query: flags&0x8000 == 0, Opcode: uint8(flags>>11) & 0x0f, RCode: uint8(flags) & 0x0f, Questions: binary.BigEndian.Uint16(data[4:6]), Answers: binary.BigEndian.Uint16(data[6:8])}
	if info.Questions == 0 {
		return info, true
	}
	name, next, err := decodeDNSName(data, 12, 0)
	if err != nil || next+4 > len(data) {
		return DNSInfo{}, false
	}
	info.QName = name
	info.QType = binary.BigEndian.Uint16(data[next : next+2])
	return info, true
}
func decodeDNSName(data []byte, pos, depth int) (string, int, error) {
	if depth > 8 {
		return "", pos, errors.New("DNS compression depth exceeded")
	}
	labels := []string{}
	originalNext := -1
	for {
		if pos >= len(data) {
			return "", pos, errors.New("DNS name truncated")
		}
		n := int(data[pos])
		pos++
		if n == 0 {
			break
		}
		if n&0xc0 == 0xc0 {
			if pos >= len(data) {
				return "", pos, errors.New("DNS pointer truncated")
			}
			pointer := (n&0x3f)<<8 | int(data[pos])
			pos++
			if originalNext < 0 {
				originalNext = pos
			}
			suffix, _, err := decodeDNSName(data, pointer, depth+1)
			if err != nil {
				return "", pos, err
			}
			labels = append(labels, suffix)
			break
		}
		if n > 63 || pos+n > len(data) {
			return "", pos, errors.New("invalid DNS label")
		}
		label := string(data[pos : pos+n])
		for _, r := range label {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
				return "", pos, fmt.Errorf("invalid DNS label character")
			}
		}
		labels = append(labels, label)
		pos += n
	}
	if originalNext >= 0 {
		pos = originalNext
	}
	return strings.Join(labels, "."), pos, nil
}
func parseSSH(data []byte) (SSHInfo, bool) {
	if len(data) < 8 || !strings.HasPrefix(string(data), "SSH-") {
		return SSHInfo{}, false
	}
	line := string(data)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	parts := strings.SplitN(line, "-", 3)
	if len(parts) != 3 {
		return SSHInfo{}, false
	}
	rest := strings.SplitN(parts[2], " ", 2)
	info := SSHInfo{ProtocolVersion: parts[1], Software: rest[0]}
	if len(rest) == 2 {
		info.Comment = rest[1]
	}
	return info, true
}
