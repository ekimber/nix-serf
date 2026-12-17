package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nix-serf/internal/accesslog"
	"nix-serf/internal/server"
	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

var version = "0.1.0"

func main() {
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("nix-serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Serve a Nix store as a binary cache over HTTP.\n\nOptions:\n")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nEnvironment:\n")
		fmt.Fprintf(os.Stderr, "  NIX_SECRET_KEY_FILE  Nix secret key used to sign narinfo files\n")
		fmt.Fprintf(os.Stderr, "  NIX_STORE_DIR        Nix store directory (default /nix/store)\n")
		fmt.Fprintf(os.Stderr, "  NIX_REMOTE           Nix store URL, passed through to the nix CLI\n")
	}

	var (
		listen      string
		host        string
		port        int
		accessLog   string
		priority    int
		storeDir    string
		nixBin      string
		logLevel    string
		logFormat   string
		showVersion bool
	)
	fs.StringVar(&listen, "listen", "", "address to listen on (default :5000)")
	fs.StringVar(&host, "host", "", "host to listen on when --listen is not set (default all interfaces)")
	fs.IntVar(&port, "port", 5000, "port to listen on when --listen is not set")
	fs.StringVar(&accessLog, "access-log", "", "write access log to this file (e.g. /dev/stderr, or - for stdout)")
	fs.IntVar(&priority, "priority", 30, "binary cache priority advertised in /nix-cache-info")
	fs.StringVar(&storeDir, "store-dir", "", "Nix store directory (default $NIX_STORE_DIR or /nix/store)")
	fs.StringVar(&nixBin, "nix-bin", "nix", "path to the nix executable")
	fs.StringVar(&logLevel, "log-level", "info", "log level: debug, info, warn, error")
	fs.StringVar(&logFormat, "log-format", "text", "log format: text or json")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "nix-serve: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if showVersion {
		fmt.Printf("nix-serve %s\n", version)
		return 0
	}

	level, err := parseLogLevel(logLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nix-serve: %v\n", err)
		return 2
	}
	var handlerOptions slog.HandlerOptions
	handlerOptions.Level = level
	var logHandler slog.Handler
	switch strings.ToLower(strings.TrimSpace(logFormat)) {
	case "text":
		logHandler = slog.NewTextHandler(os.Stderr, &handlerOptions)
	case "json":
		logHandler = slog.NewJSONHandler(os.Stderr, &handlerOptions)
	default:
		fmt.Fprintf(os.Stderr, "nix-serve: invalid --log-format %q (want text or json)\n", logFormat)
		return 2
	}
	logger := slog.New(logHandler)

	if storeDir == "" {
		storeDir = os.Getenv("NIX_STORE_DIR")
	}
	if storeDir == "" {
		storeDir = "/nix/store"
	}
	storeDir = strings.TrimRight(storeDir, "/")
	if storeDir == "" {
		storeDir = "/"
	}

	if listen == "" {
		listen = net.JoinHostPort(host, strconv.Itoa(port))
	}

	var signingKey *signing.Key
	if keyFile, ok := os.LookupEnv("NIX_SECRET_KEY_FILE"); ok {
		key, err := signing.LoadKey(keyFile)
		if err != nil {
			logger.Error("cannot load secret key", "file", keyFile, "error", err)
			return 1
		}
		signingKey = key
	}

	accessWriter := os.Stdout
	if accessLog != "" && accessLog != "-" {
		f, err := openAppendLogFile(accessLog)
		if err != nil {
			logger.Error("cannot open access log", "path", accessLog, "error", err)
			return 1
		}
		defer f.Close()
		if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			logger.Warn("access log is group/world accessible", "path", accessLog, "mode", info.Mode().Perm().String())
		}
		accessWriter = f
	}

	st := store.NewCLIStore(storeDir, nixBin, logger)
	srv := server.New(st, storeDir, priority, signingKey, logger)

	var handler http.Handler = accesslog.RequestLogger(logger)(srv)
	if accessLog != "" {
		handler = accesslog.New(accessWriter).Wrap(handler)
	}

	httpServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		logger.Error("cannot listen", "address", listen, "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startupAttrs := []any{
		"version", version,
		"listen", listener.Addr().String(),
		"store_dir", storeDir,
		"priority", priority,
		"signing", signingKey != nil,
		"nix_bin", nixBin,
		"access_log", accessLogDestination(accessLog),
		"nix_remote", redactNixRemote(os.Getenv("NIX_REMOTE")),
	}
	if signingKey != nil {
		startupAttrs = append(startupAttrs, "signing_key", signingKey.Name)
	}
	logger.Info("nix-serve listening", startupAttrs...)
	if signingKey == nil {
		logger.Warn("no signing key configured; narinfo files will be served unsigned unless the store provides signatures")
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpServer.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error", err)
			return 1
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("graceful shutdown timed out; forcing close", "error", err)
			if cerr := httpServer.Close(); cerr != nil {
				logger.Error("force close failed", "error", cerr)
			}
		} else {
			logger.Info("server stopped gracefully")
		}
	}
	return 0
}
