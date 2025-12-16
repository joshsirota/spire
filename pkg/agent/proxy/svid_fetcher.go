package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/sirupsen/logrus"
	workloadapi "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// WorkloadAPIClient is an implementation of SVIDFetcher that uses the SPIRE Workload API
type WorkloadAPIClient struct {
	socketPath string
	logger     logrus.FieldLogger
}

// NewWorkloadAPIClient creates a new SPIRE Workload API client
func NewWorkloadAPIClient(socketPath string, logger logrus.FieldLogger) *WorkloadAPIClient {
	if logger == nil {
		logger = logrus.StandardLogger()
	}
	return &WorkloadAPIClient{
		socketPath: socketPath,
		logger:     logger,
	}
}

// FetchX509SVID fetches an X.509 SVID from the SPIRE agent for a specific destination
// The workloadCreds parameter contains the PID/UID/GID of the actual workload (from SO_PEERCRED)
func (c *WorkloadAPIClient) FetchX509SVID(ctx context.Context, workloadCreds *PeerCredentials, destinationURL string) (*tls.Certificate, error) {
	c.logger.WithFields(logrus.Fields{
		"workload_pid": workloadCreds.PID,
		"workload_uid": workloadCreds.UID,
		"workload_gid": workloadCreds.GID,
		"destination":  destinationURL,
	}).Debug("Fetching X.509 SVID from SPIRE agent")

	// Connect to SPIRE agent via Unix domain socket
	conn, err := grpc.DialContext(
		ctx,
		"unix://"+c.socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SPIRE agent: %w", err)
	}
	defer conn.Close()

	// Create Workload API client
	client := workloadapi.NewSpiffeWorkloadAPIClient(conn)

	// Add security header required by SPIRE Workload API
	header := metadata.Pairs("workload.spiffe.io", "true")
	ctx = metadata.NewOutgoingContext(ctx, header)

	// Request X.509 SVID with destination URL and on_behalf_of credentials
	req := &workloadapi.X509SVIDRequest{
		DestinationUrl: destinationURL,
		OnBehalfOf: &workloadapi.WorkloadCredentials{
			Pid: workloadCreds.PID,
			Uid: workloadCreds.UID,
			Gid: workloadCreds.GID,
		},
	}

	stream, err := client.FetchX509SVID(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch X.509 SVID: %w", err)
	}

	// Receive the first response from the stream
	resp, err := stream.Recv()
	if err != nil {
		return nil, fmt.Errorf("failed to receive X.509 SVID response: %w", err)
	}

	if len(resp.Svids) == 0 {
		return nil, fmt.Errorf("no SVIDs returned from SPIRE agent")
	}

	// When using on_behalf_of, the agent may return multiple SVIDs that match the UID
	// We need to skip the proxy's own SVID and use the workload's SVID
	var svid *workloadapi.X509SVID
	for _, s := range resp.Svids {
		// Skip the transparent-proxy identity (that's us, not the workload)
		if s.SpiffeId != "spiffe://example.org/transparent-proxy" {
			svid = s
			c.logger.WithField("selected_spiffe_id", s.SpiffeId).Debug("Selected workload SVID (filtered out proxy identity)")
			break
		}
	}

	if svid == nil {
		return nil, fmt.Errorf("no workload SVID found (only proxy identity returned)")
	}

	// The X509Svid field contains the DER-encoded certificate (single bytes field)
	// We need to parse it to get individual certificates
	if len(svid.X509Svid) == 0 {
		return nil, fmt.Errorf("no certificate data in SVID")
	}

	// X509Svid is already a []byte (DER-encoded certificate chain)
	// For tls.Certificate, we need [][]byte where each element is one cert
	certs := [][]byte{svid.X509Svid}

	// Parse the private key
	key, err := x509.ParsePKCS8PrivateKey(svid.X509SvidKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	// Create tls.Certificate
	tlsCert := &tls.Certificate{
		Certificate: certs,
		PrivateKey:  key,
	}

	// Parse the leaf certificate for logging
	leafCert, err := x509.ParseCertificate(certs[0])
	if err != nil {
		c.logger.Warnf("Failed to parse leaf certificate: %v", err)
	} else {
		c.logger.WithFields(logrus.Fields{
			"spiffe_id": svid.SpiffeId,
			"expires":   leafCert.NotAfter,
		}).Info("Successfully fetched X.509 SVID")
	}

	return tlsCert, nil
}

// FetchX509SVIDStream establishes a streaming connection to receive SVID updates
// This is useful for long-lived proxies that want to receive updated SVIDs
func (c *WorkloadAPIClient) FetchX509SVIDStream(ctx context.Context, handler func(*workloadapi.X509SVIDResponse) error) error {
	c.logger.Debug("Establishing streaming connection to SPIRE agent")

	// Connect to SPIRE agent
	conn, err := grpc.DialContext(
		ctx,
		"unix://"+c.socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return fmt.Errorf("failed to connect to SPIRE agent: %w", err)
	}
	defer conn.Close()

	// Create Workload API client
	client := workloadapi.NewSpiffeWorkloadAPIClient(conn)

	// Start streaming
	stream, err := client.FetchX509SVID(ctx, &workloadapi.X509SVIDRequest{})
	if err != nil {
		return fmt.Errorf("failed to start SVID stream: %w", err)
	}

	for {
		resp, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("stream error: %w", err)
		}

		if err := handler(resp); err != nil {
			return fmt.Errorf("handler error: %w", err)
		}
	}
}
