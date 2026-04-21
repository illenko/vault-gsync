package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/illenko/vault-gsync/internal/config"
	gosync "github.com/illenko/vault-gsync/internal/sync"
	"github.com/illenko/vault-gsync/internal/vault"
)

func main() {
	var configFile string
	var dryRun bool
	var runOnce bool

	root := &cobra.Command{
		Use:     "vault-gsync",
		Short:   "Sync secrets between Vault instances",
		Version: "0.11.0",
		RunE: func(cmd *cobra.Command, args []string) error {
			return run(configFile, dryRun, runOnce)
		},
	}

	root.Flags().StringVar(&configFile, "config", "./vault-gsync.yaml", "Configuration file")
	root.Flags().BoolVar(&dryRun, "dry-run", false, "Do not write to destination Vault")
	root.Flags().BoolVar(&runOnce, "once", false, "Run full sync once then exit")

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func run(configFile string, dryRun, runOnce bool) error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		slog.Error("Failed to load config", "file", configFile, "error", err)
		return err
	}
	slog.Info("Config loaded", "file", configFile, "id", cfg.ID)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ch := make(chan gosync.SecretOp, 100)

	slog.Info("Connecting to source", "url", cfg.Src.URL)
	srcClient, err := vault.NewClient(&cfg.Src.VaultHost, cfg.Src.Version, cfg.Src.Namespace)
	if err != nil {
		slog.Error("Failed to connect to source", "url", cfg.Src.URL, "error", err)
		return err
	}

	slog.Info("Connecting to destination", "url", cfg.Dst.URL)
	dstClient, err := vault.NewClient(&cfg.Dst.VaultHost, cfg.Dst.Version, cfg.Dst.Namespace)
	if err != nil {
		slog.Error("Failed to connect to destination", "url", cfg.Dst.URL, "error", err)
		return err
	}

	slog.Info("Audit device exists", "id", cfg.ID, "exists", gosync.AuditDeviceExists(cfg.ID, srcClient))

	if runOnce {
		gosync.FullSync(ctx, cfg.Src.Prefix, cfg.Src.Backends, srcClient, ch)
		gosync.SyncWorker(ctx, ch, cfg, srcClient, dstClient, dryRun, true)
		return nil
	}

	// Start audit log TCP listener if configured
	if cfg.Bind != "" {
		slog.Info("Listening for audit logs", "addr", cfg.Bind)
		ln, err := net.Listen("tcp", cfg.Bind)
		if err != nil {
			slog.Error("Failed to bind", "addr", cfg.Bind, "error", err)
			return err
		}
		go func() {
			<-ctx.Done()
			ln.Close()
		}()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go gosync.LogSync(ctx, cfg, conn, ch)
			}
		}()
	}

	go vault.TokenWorker(ctx, &cfg.Src.VaultHost, cfg.Src.Version, srcClient, cfg.Src.Namespace)
	go vault.TokenWorker(ctx, &cfg.Dst.VaultHost, cfg.Dst.Version, dstClient, cfg.Dst.Namespace)
	go gosync.FullSyncWorker(ctx, cfg, srcClient, ch)
	gosync.SyncWorker(ctx, ch, cfg, srcClient, dstClient, dryRun, false)

	return nil
}
