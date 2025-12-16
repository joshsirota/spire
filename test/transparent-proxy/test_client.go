package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	var (
		url       = flag.String("url", "https://httpbin.org/get", "URL to fetch")
		caCert    = flag.String("ca-cert", "", "Path to Illumio CA certificate (for testing without system trust store)")
		skipVerify = flag.Bool("skip-verify", false, "Skip TLS verification (insecure, for testing only)")
		count     = flag.Int("count", 1, "Number of requests to make")
		delay     = flag.Duration("delay", time.Second, "Delay between requests")
	)

	flag.Parse()

	// Create HTTP client
	client := createHTTPClient(*caCert, *skipVerify)

	fmt.Printf("Test Client - Making requests to: %s\n", *url)
	fmt.Printf("Requests: %d, Delay: %v\n\n", *count, *delay)

	successCount := 0
	failCount := 0

	for i := 0; i < *count; i++ {
		if i > 0 {
			time.Sleep(*delay)
		}

		fmt.Printf("[%d/%d] Sending request to %s...\n", i+1, *count, *url)

		resp, elapsed, err := makeRequest(client, *url)
		if err != nil {
			fmt.Printf("  ❌ ERROR: %v\n", err)
			failCount++
			continue
		}

		fmt.Printf("  ✅ SUCCESS: Status=%d, Time=%v, Length=%d bytes\n",
			resp.StatusCode, elapsed, resp.ContentLength)

		if resp.StatusCode == http.StatusOK {
			successCount++
		} else {
			failCount++
		}

		// Print response headers (useful for debugging)
		if *count == 1 {
			fmt.Println("\n  Response Headers:")
			for key, values := range resp.Header {
				for _, value := range values {
					fmt.Printf("    %s: %s\n", key, value)
				}
			}
		}
	}

	fmt.Printf("\n=== Summary ===\n")
	fmt.Printf("Total: %d, Success: %d, Failed: %d\n", *count, successCount, failCount)

	if failCount > 0 {
		os.Exit(1)
	}
}

func createHTTPClient(caCertPath string, skipVerify bool) *http.Client {
	tlsConfig := &tls.Config{}

	if skipVerify {
		fmt.Println("⚠️  WARNING: TLS verification disabled (insecure)")
		tlsConfig.InsecureSkipVerify = true
	} else if caCertPath != "" {
		// Load custom CA certificate
		caCert, err := os.ReadFile(caCertPath)
		if err != nil {
			fmt.Printf("Failed to read CA certificate: %v\n", err)
			os.Exit(1)
		}

		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			fmt.Println("Failed to parse CA certificate")
			os.Exit(1)
		}

		tlsConfig.RootCAs = caCertPool
		fmt.Printf("Using custom CA certificate: %s\n", caCertPath)
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
		// Disable connection pooling to force new connections
		DisableKeepAlives: true,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}
}

func makeRequest(client *http.Client, url string) (*http.Response, time.Duration, error) {
	start := time.Now()

	resp, err := client.Get(url)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	// Read the body to ensure complete response
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, 0, fmt.Errorf("failed to read response body: %w", err)
	}

	elapsed := time.Since(start)

	// Update content length
	resp.ContentLength = int64(len(body))

	return resp, elapsed, nil
}
