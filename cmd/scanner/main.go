// Command scanner runs the yara-registry-scanner HTTP service.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/docker/docker/client"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/InfraSecID/yara-registry-scanner/internal/auth"
	"github.com/InfraSecID/yara-registry-scanner/internal/dashboard"
	"github.com/InfraSecID/yara-registry-scanner/internal/logger"
	"github.com/InfraSecID/yara-registry-scanner/internal/metrics"
	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
	"github.com/InfraSecID/yara-registry-scanner/internal/store"
	"github.com/InfraSecID/yara-registry-scanner/internal/webhook"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

type config struct {
	port              string
	webhookSecret     string
	yaraRulesPath     string
	tempDir           string
	logLevel          string
	maxFileSizeMB     int64
	maxExtractSizeMB  int64
	registryHost      string
	callbackURL       string
	workers           int
	queueSize         int
	scanTimeout       time.Duration
	yaraTimeout       time.Duration
	trivyPath         string
	trivyCacheDir     string
	databasePath      string
	bootstrapAdmin    string
	bootstrapPass     string
	cookieSecure      bool
	oidcIssuer        string
	oidcClientID      string
	oidcClientSecret  string
	oidcCallbackURL   string
	registryAllowlist []string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	log := logger.New(cfg.logLevel)
	slog.SetDefault(log)
	log.Info("starting yara-registry-scanner",
		"version", version,
		"port", cfg.port,
		"rules_path", cfg.yaraRulesPath,
		"temp_dir", cfg.tempDir,
		"max_file_size_mb", cfg.maxFileSizeMB,
		"max_extract_size_mb", cfg.maxExtractSizeMB,
		"workers", cfg.workers,
		"hmac_enabled", cfg.webhookSecret != "",
		"callback_configured", cfg.callbackURL != "",
	)
	if cfg.webhookSecret == "" {
		log.Warn("WEBHOOK_SECRET is not set; signature verification is DISABLED (development only)")
	}
	if cfg.webhookSecret == "change-me" {
		log.Warn("WEBHOOK_SECRET is the example value; rotate it before exposing this service")
	}

	if err := ensureWritableDir(cfg.tempDir); err != nil {
		return fmt.Errorf("prepare TEMP_DIR: %w", err)
	}
	if err := ensureWritableDir(filepath.Dir(cfg.databasePath)); err != nil {
		return fmt.Errorf("prepare DATABASE_PATH directory: %w", err)
	}
	if err := ensureWritableDir(cfg.trivyCacheDir); err != nil {
		return fmt.Errorf("prepare TRIVY_CACHE_DIR: %w", err)
	}

	yaraScanner, err := scanner.NewYARAScanner(cfg.yaraRulesPath, cfg.yaraTimeout, log)
	if err != nil {
		return fmt.Errorf("load YARA rules: %w", err)
	}
	defer yaraScanner.Close()
	log.Info("YARA rules loaded", "rule_count", yaraScanner.RuleCount(), "rules_path", yaraScanner.RulesPath())

	dockerClient, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("init Docker client: %w", err)
	}
	defer dockerClient.Close()

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	m := metrics.New(registry)

	imageScanner := scanner.New(dockerClient, yaraScanner, scanner.Config{
		TempDir:          cfg.tempDir,
		TrivyPath:        cfg.trivyPath,
		TrivyCacheDir:    cfg.trivyCacheDir,
		MaxFileSizeBytes: cfg.maxFileSizeMB << 20,
		MaxExtractBytes:  cfg.maxExtractSizeMB << 20,
		YARATimeout:      cfg.yaraTimeout,
		ScanTimeout:      cfg.scanTimeout,
	}, log, m)

	database, err := store.Open(context.Background(), cfg.databasePath)
	if err != nil {
		return err
	}
	defer database.Close()
	incompleteScans, err := database.ListIncompleteScans(context.Background())
	if err != nil {
		return err
	}
	if len(incompleteScans) > 10000 {
		return errors.New("too many interrupted scans to recover safely")
	}
	queueSize := cfg.queueSize
	if queueSize < len(incompleteScans) {
		queueSize = len(incompleteScans)
	}
	if err := database.RequeueInterruptedScans(context.Background()); err != nil {
		return err
	}

	authService, err := auth.New(context.Background(), database, auth.Config{
		BootstrapUsername: cfg.bootstrapAdmin,
		BootstrapPassword: cfg.bootstrapPass,
		CookieSecure:      cfg.cookieSecure,
		OIDCIssuer:        cfg.oidcIssuer,
		OIDCClientID:      cfg.oidcClientID,
		OIDCClientSecret:  cfg.oidcClientSecret,
		OIDCCallbackURL:   cfg.oidcCallbackURL,
	})
	if err != nil {
		return fmt.Errorf("initialize authentication: %w", err)
	}

	webhookHandler, err := webhook.New(webhook.Config{
		Secret:              cfg.webhookSecret,
		CallbackURL:         cfg.callbackURL,
		RegistryHost:        cfg.registryHost,
		Workers:             cfg.workers,
		QueueSize:           queueSize,
		MaxBodyBytes:        1 << 20,
		MaxEventsPerRequest: 50,
		OnQueued: func(id, image, requestedBy string) error {
			return database.CreateScan(context.Background(), id, image, requestedBy)
		},
		OnStarted: func(id string) error {
			return database.SetScanRunning(context.Background(), id)
		},
		OnFinished: func(id string, result *scanner.ScanResult, scanErr error) error {
			if scanErr != nil {
				log.Error("scan job failed", "scan_id", id, "error", scanErr)
				return database.FailScan(context.Background(), id, "Scan failed; check service logs for details.")
			}
			return database.CompleteScan(context.Background(), id, result)
		},
	}, imageScanner.ScanImage, log, m)
	if err != nil {
		return fmt.Errorf("init webhook handler: %w", err)
	}
	for _, pending := range incompleteScans {
		if err := webhookHandler.ResumeImage(pending.ID, pending.Image, pending.RequestedBy); err != nil {
			return fmt.Errorf("resume scan %s: %w", pending.ID, err)
		}
	}

	mux := http.NewServeMux()
	mux.Handle("POST /webhook", http.HandlerFunc(webhookHandler.HandleWebhook))
	mux.HandleFunc("GET /health", healthHandler)
	mux.Handle("GET /ready", readinessHandler(dockerClient, yaraScanner))
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{EnableOpenMetrics: true}))
	dashboardHandler, err := dashboard.New(database, authService, webhookHandler, cfg.registryAllowlist)
	if err != nil {
		return fmt.Errorf("initialize dashboard: %w", err)
	}
	dashboardHandler.Register(mux)

	server := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           recoverMiddleware(log, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", server.Addr, err)
	}

	serveErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("HTTP server started", "addr", listener.Addr().String())
	select {
	case <-ctx.Done():
		log.Info("shutdown signal received")
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("HTTP server: %w", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Warn("HTTP shutdown incomplete", "error", err)
	}
	if err := webhookHandler.Close(shutdownCtx); err != nil {
		log.Warn("scan worker shutdown incomplete", "error", err)
	}
	log.Info("shutdown complete")
	return nil
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func readinessHandler(dockerClient *client.Client, yaraScanner *scanner.YARAScanner) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		if _, err := dockerClient.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready", "reason": "docker daemon unreachable"})
			return
		}
		if yaraScanner.RuleCount() == 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready", "reason": "no YARA rules loaded"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
}

func recoverMiddleware(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				// Never log the panic value: it may contain attacker-influenced
				// data or internal paths. Keep it to method/path.
				log.Error("panic recovered in HTTP handler", "method", r.Method, "path", r.URL.Path)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	probe, err := os.CreateTemp(dir, ".write-probe-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(name)
	if closeErr != nil {
		return closeErr
	}
	return removeErr
}

func loadConfig() (config, error) {
	port := envString("PORT", "8080")
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return config{}, errors.New("PORT must be an integer between 1 and 65535")
	}

	maxFileSizeMB, err := envInt64("MAX_FILE_SIZE_MB", 100, 1, 10240)
	if err != nil {
		return config{}, err
	}
	maxExtractSizeMB, err := envInt64("MAX_EXTRACT_SIZE_MB", 4096, 64, 102400)
	if err != nil {
		return config{}, err
	}
	workers, err := envInt64("SCAN_WORKERS", 2, 1, 64)
	if err != nil {
		return config{}, err
	}
	queueSize, err := envInt64("SCAN_QUEUE_SIZE", 100, 1, 10000)
	if err != nil {
		return config{}, err
	}
	scanTimeout, err := envDuration("SCAN_TIMEOUT", "15m", time.Minute, 2*time.Hour)
	if err != nil {
		return config{}, err
	}
	yaraTimeout, err := envDuration("YARA_SCAN_TIMEOUT", "30s", time.Second, 5*time.Minute)
	if err != nil {
		return config{}, err
	}
	if yaraTimeout > scanTimeout {
		return config{}, errors.New("YARA_SCAN_TIMEOUT must not exceed SCAN_TIMEOUT")
	}
	if len(os.Getenv("BOOTSTRAP_ADMIN_PASSWORD")) < 16 || len(os.Getenv("BOOTSTRAP_ADMIN_PASSWORD")) > 72 {
		return config{}, errors.New("BOOTSTRAP_ADMIN_PASSWORD must be between 16 and 72 characters")
	}
	webhookSecret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
	if webhookSecret != "" && len(webhookSecret) < 32 {
		return config{}, errors.New("WEBHOOK_SECRET must be at least 32 characters when set")
	}
	cookieSecure, err := strconv.ParseBool(envString("COOKIE_SECURE", "false"))
	if err != nil {
		return config{}, errors.New("COOKIE_SECURE must be true or false")
	}

	registryHost := strings.TrimSpace(os.Getenv("REGISTRY_HOST"))
	if registryHost != "" && (strings.Contains(registryHost, "://") || strings.ContainsAny(registryHost, "/ \t\r\n")) {
		return config{}, errors.New("REGISTRY_HOST must be host[:port] without a scheme or path")
	}

	return config{
		port:              port,
		webhookSecret:     webhookSecret,
		yaraRulesPath:     envString("YARA_RULES_PATH", "./rules"),
		tempDir:           envString("TEMP_DIR", "/tmp/scans"),
		logLevel:          envString("LOG_LEVEL", "info"),
		maxFileSizeMB:     maxFileSizeMB,
		maxExtractSizeMB:  maxExtractSizeMB,
		registryHost:      registryHost,
		callbackURL:       strings.TrimSpace(os.Getenv("CALLBACK_URL")),
		workers:           int(workers),
		queueSize:         int(queueSize),
		scanTimeout:       scanTimeout,
		yaraTimeout:       yaraTimeout,
		trivyPath:         envString("TRIVY_PATH", "/usr/local/bin/trivy"),
		trivyCacheDir:     envString("TRIVY_CACHE_DIR", "/var/lib/trivy"),
		databasePath:      envString("DATABASE_PATH", "/data/scanner.db"),
		bootstrapAdmin:    envString("BOOTSTRAP_ADMIN_USERNAME", "admin"),
		bootstrapPass:     os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		cookieSecure:      cookieSecure,
		oidcIssuer:        strings.TrimSpace(os.Getenv("OIDC_ISSUER")),
		oidcClientID:      strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID")),
		oidcClientSecret:  os.Getenv("OIDC_CLIENT_SECRET"),
		oidcCallbackURL:   strings.TrimSpace(os.Getenv("OIDC_CALLBACK_URL")),
		registryAllowlist: splitCSV(envString("REGISTRY_ALLOWLIST", "registry:5000")),
	}, nil
}

func envString(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func envInt64(name string, fallback, min, max int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", name, min, max)
	}
	return value, nil
}

func envDuration(name, fallback string, min, max time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		raw = fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", name, min, max)
	}
	return value, nil
}
