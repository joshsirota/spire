package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// ConnectionLog represents a single connection attempt
type ConnectionLog struct {
	Timestamp        time.Time `json:"timestamp"`
	WorkloadSpiffeID string    `json:"workload_spiffe_id"`
	DestinationURL   string    `json:"destination_url"`
	Allowed          bool      `json:"allowed"`
	Error            string    `json:"error,omitempty"`
}

// FileConnectionLogger logs connection attempts to a file in JSON format
// This serves as the "flow log equivalent" for identity-based networking
type FileConnectionLogger struct {
	file   *os.File
	mu     sync.Mutex
	logger logrus.FieldLogger
}

// NewFileConnectionLogger creates a new file-based connection logger
func NewFileConnectionLogger(filePath string, logger logrus.FieldLogger) (*FileConnectionLogger, error) {
	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %w", err)
	}

	if logger == nil {
		logger = logrus.StandardLogger()
	}

	return &FileConnectionLogger{
		file:   file,
		logger: logger,
	}, nil
}

// LogConnection logs a connection attempt
func (l *FileConnectionLogger) LogConnection(workloadSpiffeID, destinationURL string, allowed bool, err error) {
	entry := ConnectionLog{
		Timestamp:        time.Now().UTC(),
		WorkloadSpiffeID: workloadSpiffeID,
		DestinationURL:   destinationURL,
		Allowed:          allowed,
	}

	if err != nil {
		entry.Error = err.Error()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Write as JSON
	encoder := json.NewEncoder(l.file)
	if err := encoder.Encode(entry); err != nil {
		l.logger.Errorf("Failed to write connection log: %v", err)
	}
}

// Close closes the log file
func (l *FileConnectionLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

// StructuredConnectionLogger logs connection attempts using structured logging
// This is useful for integration with log aggregation systems
type StructuredConnectionLogger struct {
	logger logrus.FieldLogger
}

// NewStructuredConnectionLogger creates a new structured logger
func NewStructuredConnectionLogger(logger logrus.FieldLogger) *StructuredConnectionLogger {
	if logger == nil {
		logger = logrus.StandardLogger()
	}
	return &StructuredConnectionLogger{
		logger: logger,
	}
}

// LogConnection logs a connection attempt using structured logging
func (l *StructuredConnectionLogger) LogConnection(workloadSpiffeID, destinationURL string, allowed bool, err error) {
	fields := logrus.Fields{
		"event_type":         "connection_attempt",
		"workload_spiffe_id": workloadSpiffeID,
		"destination_url":    destinationURL,
		"allowed":            allowed,
		"timestamp":          time.Now().UTC(),
	}

	if err != nil {
		fields["error"] = err.Error()
	}

	if allowed {
		l.logger.WithFields(fields).Info("Connection allowed")
	} else {
		l.logger.WithFields(fields).Warn("Connection denied")
	}
}

// MultiLogger combines multiple connection loggers
type MultiLogger struct {
	loggers []ConnectionLogger
}

// NewMultiLogger creates a logger that writes to multiple destinations
func NewMultiLogger(loggers ...ConnectionLogger) *MultiLogger {
	return &MultiLogger{
		loggers: loggers,
	}
}

// LogConnection logs to all configured loggers
func (m *MultiLogger) LogConnection(workloadSpiffeID, destinationURL string, allowed bool, err error) {
	for _, logger := range m.loggers {
		logger.LogConnection(workloadSpiffeID, destinationURL, allowed, err)
	}
}
