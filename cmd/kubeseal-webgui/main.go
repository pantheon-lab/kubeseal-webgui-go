package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pantheon-lab/kubeseal-webgui-go/internal/auth"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/cluster"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/config"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/k8s"
	"github.com/pantheon-lab/kubeseal-webgui-go/internal/server"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	hashPassword := flag.Bool("hash-password", false, "Read a password from stdin and output a salted PBKDF2-SHA256 hash for BASIC_AUTH_PASSWORD_HASH")
	flag.Parse()

	if *hashPassword {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubeseal-webgui: read stdin: %v\n", err)
			os.Exit(1)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		clear(raw)
		encoded, err := auth.HashPassword(pw, auth.DefaultIterations)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubeseal-webgui: hash password: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(encoded)
		return
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kubeseal-webgui: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(version)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	logger := newLogger(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(logger)

	logger.Info("starting kubeseal-webgui",
		"version", cfg.Version,
		"engine", "native-go",
		"listen_addr", cfg.ListenAddr,
		"base_path", cfg.BasePath,
		"auto_fetch", cfg.AutoFetch,
		"auto_fetch_method", cfg.AutoFetchMethod,
		"cert_fingerprint_pinned", cfg.CertFingerprint != "",
		"mock_enabled", cfg.MockEnabled,
		"namespace_listing", cfg.EnableNamespaceList,
		"sealed_secret_import", cfg.EnableSealedSecretImp,
		"basic_auth_enabled", cfg.BasicAuthUser != "",
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var k8sClient k8s.Resolver
	if cfg.MockEnabled {
		k8sClient = &k8s.MockResolver{NamespaceCount: cfg.MockNamespaceCount}
	} else {
		client, k8sErr := k8s.NewInClusterClient()
		if k8sErr != nil {
			logger.Warn("in-cluster Kubernetes client unavailable; cluster queries disabled", "reason", k8sErr)
		} else {
			k8sClient = client
		}
	}

	startupCtx, cancelStartup := context.WithTimeout(ctx, 30*time.Second)
	store, err := cluster.NewStore(startupCtx, cfg, k8sClient, logger)
	cancelStartup()
	if err != nil {
		return fmt.Errorf("initialize cluster certificates: %w", err)
	}

	store.StartRefreshLoop(ctx, cfg.CertRefreshInterval)

	srvHandler, err := server.New(cfg, store, k8sClient, logger)
	if err != nil {
		return fmt.Errorf("initialize HTTP server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.ListenAddr, "base_path", cfg.BasePath)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("HTTP server error: %w", err)
	case <-ctx.Done():
		logger.Info("shutting down gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		logger.Info("shutdown complete")
		return nil
	}
}

func newLogger(level slog.Level, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
