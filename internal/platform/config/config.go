package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	HTTPAddress       string
	APIKey            string
	LogLevel          string
	StateFile         string
	MaxBodyBytes      int64
	RequestTimeout    time.Duration
	RateLimitPerMin   int
	MaxFlows          int
	FlowIdleTimeout   time.Duration
	MaxStreamBytes    int
	MaxEvidence       int
	RetentionInterval time.Duration
}

func Default() Config {
	return Config{
		HTTPAddress:       ":18334",
		APIKey:            "development-key",
		LogLevel:          "info",
		StateFile:         "data/state.json",
		MaxBodyBytes:      2 << 20,
		RequestTimeout:    10 * time.Second,
		RateLimitPerMin:   600,
		MaxFlows:          4096,
		FlowIdleTimeout:   5 * time.Minute,
		MaxStreamBytes:    1 << 20,
		MaxEvidence:       10000,
		RetentionInterval: time.Minute,
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		file, err := os.Open(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("open config: %w", err)
		}
		if err == nil {
			defer file.Close()
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				key, value, ok := strings.Cut(line, ":")
				if !ok {
					return Config{}, fmt.Errorf("invalid config line %q", line)
				}
				if err := apply(&cfg, strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), "\"'")); err != nil {
					return Config{}, err
				}
			}
			if err := scanner.Err(); err != nil {
				return Config{}, fmt.Errorf("read config: %w", err)
			}
		}
	}
	for key, value := range map[string]string{
		"http_address": os.Getenv("NIDS_HTTP_ADDRESS"), "api_key": os.Getenv("NIDS_API_KEY"),
		"log_level": os.Getenv("NIDS_LOG_LEVEL"), "state_file": os.Getenv("NIDS_STATE_FILE"),
		"max_body_bytes": os.Getenv("NIDS_MAX_BODY_BYTES"), "request_timeout": os.Getenv("NIDS_REQUEST_TIMEOUT"),
		"rate_limit_per_min": os.Getenv("NIDS_RATE_LIMIT_PER_MIN"), "max_flows": os.Getenv("NIDS_MAX_FLOWS"),
		"flow_idle_timeout": os.Getenv("NIDS_FLOW_IDLE_TIMEOUT"), "max_stream_bytes": os.Getenv("NIDS_MAX_STREAM_BYTES"),
	} {
		if value != "" {
			if err := apply(&cfg, key, value); err != nil {
				return Config{}, fmt.Errorf("environment %s: %w", key, err)
			}
		}
	}
	return cfg, cfg.Validate()
}

func apply(cfg *Config, key, value string) error {
	switch key {
	case "http_address":
		cfg.HTTPAddress = value
	case "api_key":
		cfg.APIKey = value
	case "log_level":
		cfg.LogLevel = value
	case "state_file":
		cfg.StateFile = value
	case "max_body_bytes":
		return parseInt64(value, &cfg.MaxBodyBytes)
	case "request_timeout":
		return parseDuration(value, &cfg.RequestTimeout)
	case "rate_limit_per_min":
		return parseInt(value, &cfg.RateLimitPerMin)
	case "max_flows":
		return parseInt(value, &cfg.MaxFlows)
	case "flow_idle_timeout":
		return parseDuration(value, &cfg.FlowIdleTimeout)
	case "max_stream_bytes":
		return parseInt(value, &cfg.MaxStreamBytes)
	case "max_evidence":
		return parseInt(value, &cfg.MaxEvidence)
	case "retention_interval":
		return parseDuration(value, &cfg.RetentionInterval)
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

func parseInt(v string, out *int) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("parse integer %q: %w", v, err)
	}
	*out = n
	return nil
}
func parseInt64(v string, out *int64) error {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("parse integer %q: %w", v, err)
	}
	*out = n
	return nil
}
func parseDuration(v string, out *time.Duration) error {
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("parse duration %q: %w", v, err)
	}
	*out = d
	return nil
}

func (c Config) Validate() error {
	if c.HTTPAddress == "" {
		return errors.New("http address is required")
	}
	if c.MaxBodyBytes < 1024 || c.RequestTimeout <= 0 {
		return errors.New("invalid HTTP limits")
	}
	if c.MaxFlows < 1 || c.MaxStreamBytes < 1024 || c.MaxEvidence < 1 {
		return errors.New("invalid capacity limits")
	}
	return nil
}
