package ca

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateCA(t *testing.T) {
	ca, err := GenerateCA("Illumio Test")
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	if ca.cert == nil {
		t.Fatal("CA certificate is nil")
	}

	if ca.privateKey == nil {
		t.Fatal("CA private key is nil")
	}

	if !ca.cert.IsCA {
		t.Error("Certificate is not marked as CA")
	}

	if len(ca.cert.Subject.Organization) == 0 || ca.cert.Subject.Organization[0] != "Illumio Test" {
		t.Errorf("Unexpected organization: %v", ca.cert.Subject.Organization)
	}
}

func TestSaveAndLoad(t *testing.T) {
	// Create temporary directory
	tmpDir, err := os.MkdirTemp("", "ca-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	certPath := filepath.Join(tmpDir, "ca.crt")
	keyPath := filepath.Join(tmpDir, "ca.key")

	// Generate and save
	ca1, err := GenerateCA("Illumio Test")
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	if err := ca1.SaveToFiles(certPath, keyPath); err != nil {
		t.Fatalf("Failed to save CA: %v", err)
	}

	// Load
	ca2, err := LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("Failed to load CA: %v", err)
	}

	// Compare
	if !ca2.cert.Equal(ca1.cert) {
		t.Error("Loaded certificate doesn't match original")
	}
}

func TestGenerateServerCert(t *testing.T) {
	ca, err := GenerateCA("Illumio Test")
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	hostname := "api.example.com"
	cert, err := ca.GenerateServerCert(hostname)
	if err != nil {
		t.Fatalf("Failed to generate server cert: %v", err)
	}

	if cert == nil {
		t.Fatal("Generated certificate is nil")
	}

	// Parse the certificate
	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("Failed to parse certificate: %v", err)
	}

	if x509Cert.Subject.CommonName != hostname {
		t.Errorf("Expected CN=%s, got %s", hostname, x509Cert.Subject.CommonName)
	}

	if len(x509Cert.DNSNames) != 1 || x509Cert.DNSNames[0] != hostname {
		t.Errorf("Expected DNSNames=[%s], got %v", hostname, x509Cert.DNSNames)
	}

	// Test caching - generate again for same hostname
	cert2, err := ca.GenerateServerCert(hostname)
	if err != nil {
		t.Fatalf("Failed to generate server cert (second time): %v", err)
	}

	// Should return the same cached certificate
	if cert != cert2 {
		t.Error("Expected cached certificate to be returned")
	}
}

func TestGetTLSConfig(t *testing.T) {
	ca, err := GenerateCA("Illumio Test")
	if err != nil {
		t.Fatalf("Failed to generate CA: %v", err)
	}

	config := ca.GetTLSConfig()
	if config == nil {
		t.Fatal("TLS config is nil")
	}

	if config.GetCertificate == nil {
		t.Fatal("GetCertificate function is nil")
	}

	// Test the GetCertificate function
	hello := &tls.ClientHelloInfo{
		ServerName: "test.example.com",
	}

	cert, err := config.GetCertificate(hello)
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}

	if cert == nil {
		t.Fatal("Certificate is nil")
	}

	// Test without SNI
	helloNoSNI := &tls.ClientHelloInfo{
		ServerName: "",
	}

	_, err = config.GetCertificate(helloNoSNI)
	if err == nil {
		t.Error("Expected error when no SNI provided")
	}
}
