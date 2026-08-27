package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/enterprise-labs/stream-nids-engine/internal/bootstrap"
	"github.com/enterprise-labs/stream-nids-engine/internal/platform/config"
	"github.com/enterprise-labs/stream-nids-engine/internal/platform/logging"
)

func main() {
	configPath := flag.String("config", "configs/config.yaml", "configuration path")
	flag.Parse()
	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("load configuration", "error", err)
		os.Exit(1)
	}
	logger := logging.New(cfg.LogLevel)
	slog.SetDefault(logger)
	app, err := bootstrap.New(cfg, logger)
	if err != nil {
		logger.Error("construct application", "error", err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
	)
	defer cancel()
	if err := app.Seed(ctx); err != nil {
		logger.Error("seed application", "error", err)
		os.Exit(1)
	}
	if err := app.Run(ctx); err != nil {
		logger.Error("run application", "error", err)
		os.Exit(1)
	}
}
