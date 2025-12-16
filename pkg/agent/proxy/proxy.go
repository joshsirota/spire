package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/agent/proxy/ca"
)

// PolicyChecker defines the interface for checking egress policies
type PolicyChecker interface {
	IsAllowed(workloadSpiffeID, destinationURL string) (bool, error)
}

// SVIDFetcher defines the interface for fetching SVIDs from SPIRE agent
type SVIDFetcher interface {
	FetchX509SVID(ctx context.Context, workloadCreds *PeerCredentials, destinationURL string) (*tls.Certificate, error)
}

// ConnectionLogger defines the interface for logging connection attempts
type ConnectionLogger interface {
	LogConnection(workloadSpiffeID, destinationURL string, allowed bool, err error)
}

// Config holds the configuration for the transparent proxy
type Config struct {
	// ListenAddr is the address the proxy listens on (e.g., "127.0.0.1:15001")
	ListenAddr string

	// CA is the certificate authority for generating dynamic certificates
	CA *ca.CA

	// PolicyChecker checks if a workload is allowed to connect to a destination
	PolicyChecker PolicyChecker

	// SVIDFetcher fetches SVIDs from the SPIRE agent
	SVIDFetcher SVIDFetcher

	// ConnectionLogger logs connection attempts
	ConnectionLogger ConnectionLogger

	// WorkloadSpiffeID is optional fallback when SO_PEERCRED is not available (e.g., macOS)
	// In production, workload identity is determined dynamically via SO_PEERCRED
	WorkloadSpiffeID string

	// Logger for proxy operations
	Logger logrus.FieldLogger
}

// Proxy is the transparent proxy server
type Proxy struct {
	config   *Config
	listener net.Listener
	wg       sync.WaitGroup
	shutdown chan struct{}
}

// New creates a new transparent proxy
func New(config *Config) (*Proxy, error) {
	if config.CA == nil {
		return nil, fmt.Errorf("CA is required")
	}
	if config.PolicyChecker == nil {
		return nil, fmt.Errorf("PolicyChecker is required")
	}
	if config.SVIDFetcher == nil {
		return nil, fmt.Errorf("SVIDFetcher is required")
	}
	if config.Logger == nil {
		config.Logger = logrus.StandardLogger()
	}

	return &Proxy{
		config:   config,
		shutdown: make(chan struct{}),
	}, nil
}

// Start starts the proxy server
func (p *Proxy) Start() error {
	// Create listener with SO_PASSCRED enabled to allow SO_PEERCRED extraction
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockoptErr error
			err := c.Control(func(fd uintptr) {
				// Enable SO_PASSCRED to allow SO_PEERCRED to work
				sockoptErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
			})
			if err != nil {
				return err
			}
			return sockoptErr
		},
	}

	listener, err := lc.Listen(context.Background(), "tcp", p.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", p.config.ListenAddr, err)
	}

	p.listener = listener
	p.config.Logger.Infof("Transparent proxy listening on %s (SO_PASSCRED enabled)", p.config.ListenAddr)

	p.wg.Add(1)
	go p.acceptLoop()

	return nil
}

// Stop stops the proxy server
func (p *Proxy) Stop() {
	close(p.shutdown)
	if p.listener != nil {
		p.listener.Close()
	}
	p.wg.Wait()
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()

	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.shutdown:
				return
			default:
				p.config.Logger.Errorf("Failed to accept connection: %v", err)
				continue
			}
		}

		p.wg.Add(1)
		go p.handleConnection(conn)
	}
}

func (p *Proxy) handleConnection(clientConn net.Conn) {
	defer p.wg.Done()
	defer clientConn.Close()

	logger := p.config.Logger.WithField("client", clientConn.RemoteAddr())

	// Add panic recovery to catch any crashes
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf("PANIC in handleConnection: %v", r)
		}
	}()

	// Extract peer credentials (PID/UID/GID) from the connection
	// This identifies which workload is making the connection
	peerCreds, err := GetPeerCredentials(clientConn, logger)
	if err != nil {
		logger.Debugf("Could not get peer credentials (expected on macOS or non-iptables setup): %v", err)
		// On macOS or without iptables, SO_PEERCRED doesn't work
		// Fall back to using the configured WorkloadSpiffeID
		// In production, this would use a different mechanism
		if p.config.WorkloadSpiffeID == "" {
			logger.Error("No peer credentials and no configured workload SPIFFE ID")
			return
		}
		// Create dummy credentials based on current process (not ideal, but works for demo)
		peerCreds = &PeerCredentials{
			PID: int32(os.Getpid()),
			UID: int32(os.Getuid()),
			GID: int32(os.Getgid()),
		}
	}

	logger = logger.WithFields(logrus.Fields{
		"workload_pid": peerCreds.PID,
		"workload_uid": peerCreds.UID,
		"workload_gid": peerCreds.GID,
	})

	// Wrap in TLS to terminate the connection
	tlsConfig := p.config.CA.GetTLSConfig()
	tlsConn := tls.Server(clientConn, tlsConfig)

	// Set deadline for TLS handshake
	tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		logger.Debugf("TLS handshake failed: %v", err)
		return
	}
	tlsConn.SetDeadline(time.Time{}) // Clear deadline

	// Read the HTTP request
	reader := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		logger.Errorf("Failed to read HTTP request: %v", err)
		return
	}

	// Build the full destination URL
	destinationURL := p.buildDestinationURL(req)
	logger = logger.WithFields(logrus.Fields{
		"method":      req.Method,
		"destination": destinationURL,
	})

	logger.Infof("Connection attempt to %s", destinationURL)

	// Fetch SVID for this destination (SPIRE agent will identify the workload via on_behalf_of)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	svidCert, err := p.config.SVIDFetcher.FetchX509SVID(ctx, peerCreds, destinationURL)
	if err != nil {
		logger.Errorf("Failed to fetch SVID: %v", err)
		if p.config.ConnectionLogger != nil {
			p.config.ConnectionLogger.LogConnection("unknown", destinationURL, false, err)
		}
		p.sendErrorResponse(tlsConn, http.StatusInternalServerError, "Failed to fetch identity")
		return
	}

	// Extract SPIFFE ID from the SVID certificate
	workloadSpiffeID := ""
	if len(svidCert.Certificate) > 0 {
		cert, err := x509.ParseCertificate(svidCert.Certificate[0])
		if err == nil && len(cert.URIs) > 0 {
			workloadSpiffeID = cert.URIs[0].String()
		}
	}

	logger = logger.WithField("spiffe_id", workloadSpiffeID)
	logger.Infof("Fetched SVID for workload %s", workloadSpiffeID)

	// Check egress policy
	allowed, err := p.config.PolicyChecker.IsAllowed(workloadSpiffeID, destinationURL)
	if err != nil {
		logger.Errorf("Policy check failed: %v", err)
		if p.config.ConnectionLogger != nil {
			p.config.ConnectionLogger.LogConnection(workloadSpiffeID, destinationURL, false, err)
		}
		p.sendErrorResponse(tlsConn, http.StatusInternalServerError, "Policy check failed")
		return
	}

	// Log the connection attempt
	if p.config.ConnectionLogger != nil {
		p.config.ConnectionLogger.LogConnection(workloadSpiffeID, destinationURL, allowed, nil)
	}

	if !allowed {
		logger.Warnf("Policy denied connection to %s", destinationURL)
		p.sendErrorResponse(tlsConn, http.StatusForbidden, "Policy denied")
		return
	}

	logger.Infof("Policy allowed connection to %s", destinationURL)

	// Connect to destination with mTLS
	destConn, err := p.connectToDestination(req.Host, svidCert, logger)
	if err != nil {
		logger.Errorf("Failed to connect to destination: %v", err)
		p.sendErrorResponse(tlsConn, http.StatusBadGateway, "Failed to connect to destination")
		return
	}
	defer destConn.Close()

	logger.Infof("Connected to destination %s with mTLS", req.Host)

	// Forward the request to destination
	logger.Info("Writing HTTP request to destination")
	if err := req.Write(destConn); err != nil {
		logger.Errorf("Failed to write request to destination: %v", err)
		return
	}
	logger.Info("Successfully wrote HTTP request to destination")

	// Copy any buffered data from the reader before starting bidirectional copy
	// This handles request bodies that were buffered by bufio.Reader
	if reader.Buffered() > 0 {
		bufferedData := make([]byte, reader.Buffered())
		_, err := io.ReadFull(reader, bufferedData)
		if err != nil {
			logger.Errorf("Failed to read buffered data: %v", err)
			return
		}
		_, err = destConn.Write(bufferedData)
		if err != nil {
			logger.Errorf("Failed to write buffered data to destination: %v", err)
			return
		}
		logger.Infof("Copied %d bytes of buffered data", len(bufferedData))
	}

	// Bidirectional copy between client and destination
	logger.Info("Starting bidirectional copy")
	p.copyBidirectional(tlsConn, destConn, logger)
	logger.Info("Bidirectional copy completed")
}

func (p *Proxy) buildDestinationURL(req *http.Request) string {
	scheme := "https" // We only handle HTTPS for now
	host := req.Host
	path := req.URL.Path
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

func (p *Proxy) connectToDestination(host string, svidCert *tls.Certificate, logger logrus.FieldLogger) (net.Conn, error) {
	// Parse host to get address
	hostAddr := host
	hostname := host
	if strings.Contains(host, ":") {
		// Extract hostname without port
		hostname = host[:strings.Index(host, ":")]
	} else {
		hostAddr = host + ":443"
	}

	// Create TLS config with SVID
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*svidCert},
		ServerName:   hostname, // Required for SNI
		MinVersion:   tls.VersionTLS12,
		// TODO: Add SPIFFE-aware certificate validation
		// For now, use system root CAs to validate destination certificates
	}

	// Dial with timeout
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	logger.WithFields(logrus.Fields{
		"host":        hostAddr,
		"server_name": hostname,
	}).Debug("Connecting to destination with mTLS")

	conn, err := tls.DialWithDialer(dialer, "tcp", hostAddr, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to dial destination: %w", err)
	}

	return conn, nil
}

func (p *Proxy) sendErrorResponse(conn net.Conn, statusCode int, message string) {
	resp := &http.Response{
		StatusCode: statusCode,
		Status:     http.StatusText(statusCode),
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(message)),
	}
	resp.Header.Set("Content-Type", "text/plain")
	resp.Write(conn)
}

func (p *Proxy) copyBidirectional(client, server net.Conn, logger logrus.FieldLogger) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Server
	go func() {
		defer wg.Done()
		n, err := io.Copy(server, client)
		if err != nil && err != io.EOF {
			logger.Debugf("Error copying client->server: %v", err)
		}
		logger.Debugf("Copied %d bytes from client to server", n)
		// Close write side of server connection
		if tcpConn, ok := server.(*net.TCPConn); ok {
			tcpConn.CloseWrite()
		} else if tlsConn, ok := server.(*tls.Conn); ok {
			tlsConn.CloseWrite()
		}
	}()

	// Server -> Client
	go func() {
		defer wg.Done()
		n, err := io.Copy(client, server)
		if err != nil && err != io.EOF {
			logger.Debugf("Error copying server->client: %v", err)
		}
		logger.Debugf("Copied %d bytes from server to client", n)
		// Close write side of client connection
		if tcpConn, ok := client.(*net.TCPConn); ok {
			tcpConn.CloseWrite()
		} else if tlsConn, ok := client.(*tls.Conn); ok {
			tlsConn.CloseWrite()
		}
	}()

	wg.Wait()
}

// Helper to parse URL safely
func parseURL(rawURL string) (*url.URL, error) {
	return url.Parse(rawURL)
}
