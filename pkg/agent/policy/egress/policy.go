package egress

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy represents an egress policy for a workload
type Policy struct {
	WorkloadSpiffeID     string   `yaml:"workload_spiffe_id"`
	AllowedDestinations  []string `yaml:"allowed_destinations"`
	Description          string   `yaml:"description,omitempty"`
}

// Config represents the egress policy configuration
type Config struct {
	Policies     []Policy `yaml:"policies"`
	DefaultAllow bool     `yaml:"default_allow"`
}

// Checker checks if a workload is allowed to connect to a destination
type Checker struct {
	config Config
}

// NewChecker creates a new policy checker from a config file
func NewChecker(configPath string) (*Checker, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read policy config: %w", err)
	}

	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse policy config: %w", err)
	}

	return &Checker{config: config}, nil
}

// NewCheckerFromConfig creates a new policy checker from a Config struct
func NewCheckerFromConfig(config Config) *Checker {
	return &Checker{config: config}
}

// IsAllowed checks if a workload is allowed to connect to a destination URL
func (c *Checker) IsAllowed(workloadSpiffeID, destinationURL string) (bool, error) {
	if destinationURL == "" {
		// If no destination is specified, allow by default (backwards compatibility)
		return true, nil
	}

	// Find matching policy for the workload
	var matchedPolicy *Policy
	for i := range c.config.Policies {
		policy := &c.config.Policies[i]
		if matchesPattern(workloadSpiffeID, policy.WorkloadSpiffeID) {
			matchedPolicy = policy
			break
		}
	}

	// If no policy matches, use default
	if matchedPolicy == nil {
		return c.config.DefaultAllow, nil
	}

	// Check if destination matches any allowed pattern
	for _, allowedDest := range matchedPolicy.AllowedDestinations {
		if matchesURLPattern(destinationURL, allowedDest) {
			return true, nil
		}
	}

	return false, nil
}

// matchesPattern checks if a value matches a pattern with wildcard support
func matchesPattern(value, pattern string) bool {
	// Exact match
	if value == pattern {
		return true
	}

	// Wildcard pattern matching
	if strings.Contains(pattern, "*") {
		return matchWildcard(value, pattern)
	}

	return false
}

// matchWildcard performs simple wildcard matching
func matchWildcard(value, pattern string) bool {
	// Simple wildcard implementation
	parts := strings.Split(pattern, "*")

	if len(parts) == 1 {
		// No wildcards, exact match
		return value == pattern
	}

	currentPos := 0

	// Check first part (must be prefix if non-empty)
	if parts[0] != "" {
		if !strings.HasPrefix(value, parts[0]) {
			return false
		}
		currentPos = len(parts[0])
	}

	// Check middle parts
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(value[currentPos:], parts[i])
		if idx == -1 {
			return false
		}
		currentPos += idx + len(parts[i])
	}

	// Check last part (must be suffix if non-empty and pattern doesn't end with *)
	lastPart := parts[len(parts)-1]
	if lastPart != "" {
		if !strings.HasSuffix(value, lastPart) {
			return false
		}
		// Also ensure the last part appears after currentPos
		lastIdx := strings.LastIndex(value, lastPart)
		if lastIdx < currentPos {
			return false
		}
	}

	return true
}

// matchesURLPattern checks if a URL matches a URL pattern
func matchesURLPattern(url, pattern string) bool {
	// Exact match
	if url == pattern {
		return true
	}

	// Pattern matching with wildcards
	if strings.Contains(pattern, "*") {
		return matchURLWildcard(url, pattern)
	}

	return false
}

// matchURLWildcard performs URL-specific wildcard matching
func matchURLWildcard(url, pattern string) bool {
	// For URL patterns, we need to be more careful about wildcards
	// Pattern: "https://api.example.com/*" should match "https://api.example.com/v1/users"
	// Pattern: "https://*.example.com/*" should match "https://api.example.com/v1/users"

	// If pattern ends with /*, we need to check if the URL prefix matches the pattern prefix
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*") // Keep the "/"
		// Now check if the URL starts with something that matches the prefix pattern
		// The prefix itself might have wildcards (e.g., "https://*.example.com/")
		if strings.Contains(prefix, "*") {
			// Use general wildcard matching for the prefix part
			// We need to ensure url has at least the prefix structure
			// Find where the URL's path starts
			if !matchWildcard(url, pattern) {
				return false
			}
			return true
		}
		// Simple prefix match if no wildcards in prefix
		return strings.HasPrefix(url, prefix)
	}

	// Otherwise, use general wildcard matching
	return matchWildcard(url, pattern)
}

// GetPolicyForWorkload returns the policy for a specific workload, if any
func (c *Checker) GetPolicyForWorkload(workloadSpiffeID string) *Policy {
	for i := range c.config.Policies {
		policy := &c.config.Policies[i]
		if matchesPattern(workloadSpiffeID, policy.WorkloadSpiffeID) {
			return policy
		}
	}
	return nil
}

// DefaultConfigPath returns the default path for the egress policy configuration
func DefaultConfigPath(agentConfigDir string) string {
	return filepath.Join(agentConfigDir, "egress-policy.yaml")
}
