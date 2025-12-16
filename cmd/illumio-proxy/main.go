package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/agent/policy/egress"
	"github.com/spiffe/spire/pkg/agent/proxy"
	"github.com/spiffe/spire/pkg/agent/proxy/ca"
)

func main() {
	var (
		listenAddr       = flag.String("listen", "127.0.0.1:15001", "Address to listen on")
		caDir            = flag.String("ca-dir", "/var/lib/illumio-proxy/ca", "Directory for CA certificates")
		policyConfig     = flag.String("policy", "/etc/illumio/egress-policy.yaml", "Path to egress policy config")
		spireSocket      = flag.String("spire-socket", "/tmp/spire-agent/public/api.sock", "Path to SPIRE agent socket")
		connectionLog    = flag.String("connection-log", "/var/log/illumio/connections.log", "Path to connection log file")
		workloadSpiffeID = flag.String("workload-id", "", "SPIFFE ID of workload (for testing; will be auto-detected in production)")
		logLevel         = flag.String("log-level", "info", "Log level (debug, info, warn, error)")
		generateCA       = flag.Bool("generate-ca", false, "Generate CA certificate and exit")
	)

	flag.Parse()

	// Setup logging
	logger := logrus.New()
	logger.SetFormatter(&logrus.TextFormatter{
		FullTimestamp: true,
	})
	level, err := logrus.ParseLevel(*logLevel)
	if err != nil {
		logger.Fatalf("Invalid log level: %v", err)
	}
	logger.SetLevel(level)

	// Generate CA if requested
	if *generateCA {
		if err := generateCAFiles(*caDir, logger); err != nil {
			logger.Fatalf("Failed to generate CA: %v", err)
		}
		logger.Infof("CA certificate generated successfully in %s", *caDir)
		logger.Infof("Install %s/ca.crt in your system trust store", *caDir)
		return
	}

	logger.Infof("Starting Illumio Transparent Proxy")

	// Load or generate CA
	caManager, err := loadOrGenerateCA(*caDir, logger)
	if err != nil {
		logger.Fatalf("Failed to load CA: %v", err)
	}
	logger.Infof("CA loaded successfully")

	// Load egress policy
	policyChecker, err := egress.NewChecker(*policyConfig)
	if err != nil {
		logger.Fatalf("Failed to load egress policy: %v", err)
	}
	logger.Infof("Egress policy loaded from %s", *policyConfig)

	// Create SVID fetcher
	svidFetcher := proxy.NewWorkloadAPIClient(*spireSocket, logger)
	logger.Infof("SPIRE Workload API client configured (socket: %s)", *spireSocket)

	// Create connection logger (both file and structured)
	fileLogger, err := proxy.NewFileConnectionLogger(*connectionLog, logger)
	if err != nil {
		logger.Fatalf("Failed to create connection logger: %v", err)
	}
	defer fileLogger.Close()

	structuredLogger := proxy.NewStructuredConnectionLogger(logger)
	connectionLogger := proxy.NewMultiLogger(fileLogger, structuredLogger)
	logger.Infof("Connection logging enabled (file: %s)", *connectionLog)

	// Create proxy
	proxyConfig := &proxy.Config{
		ListenAddr:       *listenAddr,
		CA:               caManager,
		PolicyChecker:    policyChecker,
		SVIDFetcher:      svidFetcher,
		ConnectionLogger: connectionLogger,
		WorkloadSpiffeID: *workloadSpiffeID,
		Logger:           logger,
	}

	proxyServer, err := proxy.New(proxyConfig)
	if err != nil {
		logger.Fatalf("Failed to create proxy: %v", err)
	}

	// Start proxy
	if err := proxyServer.Start(); err != nil {
		logger.Fatalf("Failed to start proxy: %v", err)
	}

	logger.Infof("Transparent proxy running on %s", *listenAddr)
	logger.Info("Press Ctrl+C to stop")

	// Wait for interrupt signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Info("Shutting down...")
	proxyServer.Stop()
	logger.Info("Proxy stopped")
}

func loadOrGenerateCA(caDir string, logger logrus.FieldLogger) (*ca.CA, error) {
	certPath := fmt.Sprintf("%s/ca.crt", caDir)
	keyPath := fmt.Sprintf("%s/ca.key", caDir)

	// Try to load existing CA
	if _, err := os.Stat(certPath); err == nil {
		logger.Infof("Loading existing CA from %s", caDir)
		return ca.LoadCA(certPath, keyPath)
	}

	// Generate new CA
	logger.Infof("Generating new CA in %s", caDir)
	if err := os.MkdirAll(caDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create CA directory: %w", err)
	}

	caManager, err := ca.GenerateCA("Illumio")
	if err != nil {
		return nil, err
	}

	if err := caManager.SaveToFiles(certPath, keyPath); err != nil {
		return nil, err
	}

	logger.Warnf("New CA generated. Install %s in your system trust store!", certPath)

	return caManager, nil
}

func generateCAFiles(caDir string, logger logrus.FieldLogger) error {
	if err := os.MkdirAll(caDir, 0755); err != nil {
		return fmt.Errorf("failed to create CA directory: %w", err)
	}

	certPath := fmt.Sprintf("%s/ca.crt", caDir)
	keyPath := fmt.Sprintf("%s/ca.key", caDir)

	caManager, err := ca.GenerateCA("Illumio")
	if err != nil {
		return err
	}

	return caManager.SaveToFiles(certPath, keyPath)
}
