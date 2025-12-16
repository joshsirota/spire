package egress

import (
	"testing"
)

func TestIsAllowed(t *testing.T) {
	config := Config{
		Policies: []Policy{
			{
				WorkloadSpiffeID: "spiffe://example.org/frontend",
				AllowedDestinations: []string{
					"https://api.example.org/*",
					"https://auth.example.org/*",
				},
			},
			{
				WorkloadSpiffeID: "spiffe://example.org/backend",
				AllowedDestinations: []string{
					"https://db.internal.example.org:5432/*",
					"https://*.internal.example.org/*",
				},
			},
			{
				WorkloadSpiffeID: "spiffe://example.org/microservice-*",
				AllowedDestinations: []string{
					"https://*.internal.example.org/*",
				},
			},
		},
		DefaultAllow: false,
	}

	checker := NewCheckerFromConfig(config)

	tests := []struct {
		name             string
		workloadID       string
		destinationURL   string
		expectedAllowed  bool
		expectError      bool
	}{
		{
			name:            "exact match - frontend to api",
			workloadID:      "spiffe://example.org/frontend",
			destinationURL:  "https://api.example.org/v1/users",
			expectedAllowed: true,
		},
		{
			name:            "exact match - frontend to auth",
			workloadID:      "spiffe://example.org/frontend",
			destinationURL:  "https://auth.example.org/login",
			expectedAllowed: true,
		},
		{
			name:            "denied - frontend to db",
			workloadID:      "spiffe://example.org/frontend",
			destinationURL:  "https://db.internal.example.org:5432/query",
			expectedAllowed: false,
		},
		{
			name:            "wildcard domain - backend to cache",
			workloadID:      "spiffe://example.org/backend",
			destinationURL:  "https://cache.internal.example.org/get",
			expectedAllowed: true,
		},
		{
			name:            "wildcard workload ID",
			workloadID:      "spiffe://example.org/microservice-users",
			destinationURL:  "https://api.internal.example.org/data",
			expectedAllowed: true,
		},
		{
			name:            "no matching policy - default deny",
			workloadID:      "spiffe://example.org/unknown",
			destinationURL:  "https://api.example.org/v1/users",
			expectedAllowed: false,
		},
		{
			name:            "empty destination URL - backwards compat",
			workloadID:      "spiffe://example.org/frontend",
			destinationURL:  "",
			expectedAllowed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed, err := checker.IsAllowed(tt.workloadID, tt.destinationURL)
			if (err != nil) != tt.expectError {
				t.Errorf("unexpected error: %v", err)
			}
			if allowed != tt.expectedAllowed {
				t.Errorf("expected allowed=%v, got %v", tt.expectedAllowed, allowed)
			}
		})
	}
}

func TestMatchesPattern(t *testing.T) {
	tests := []struct {
		value    string
		pattern  string
		expected bool
	}{
		{"spiffe://example.org/frontend", "spiffe://example.org/frontend", true},
		{"spiffe://example.org/backend", "spiffe://example.org/frontend", false},
		{"spiffe://example.org/microservice-users", "spiffe://example.org/microservice-*", true},
		{"spiffe://example.org/microservice-orders", "spiffe://example.org/microservice-*", true},
		{"spiffe://example.org/other", "spiffe://example.org/microservice-*", false},
	}

	for _, tt := range tests {
		t.Run(tt.value+"_"+tt.pattern, func(t *testing.T) {
			result := matchesPattern(tt.value, tt.pattern)
			if result != tt.expected {
				t.Errorf("matchesPattern(%q, %q) = %v, want %v", tt.value, tt.pattern, result, tt.expected)
			}
		})
	}
}

func TestMatchesURLPattern(t *testing.T) {
	tests := []struct {
		url      string
		pattern  string
		expected bool
	}{
		{"https://api.example.org/v1/users", "https://api.example.org/*", true},
		{"https://api.example.org/", "https://api.example.org/*", true},
		{"https://api.example.org/v1/users", "https://auth.example.org/*", false},
		{"https://cache.internal.example.org/get", "https://*.internal.example.org/*", true},
		{"https://db.internal.example.org:5432/query", "https://*.internal.example.org:5432/*", true},
		{"https://api.example.org/exact", "https://api.example.org/exact", true},
	}

	for _, tt := range tests {
		t.Run(tt.url+"_"+tt.pattern, func(t *testing.T) {
			result := matchesURLPattern(tt.url, tt.pattern)
			if result != tt.expected {
				t.Errorf("matchesURLPattern(%q, %q) = %v, want %v", tt.url, tt.pattern, result, tt.expected)
			}
		})
	}
}

func TestTenantSpecificURLPatterns(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		pattern  string
		expected bool
	}{
		// Tenant in path - specific tenant allowed
		{
			name:     "salesforce tenant-x allowed",
			url:      "https://salesforce.com/tenant-x/api/data",
			pattern:  "https://salesforce.com/tenant-x/*",
			expected: true,
		},
		{
			name:     "salesforce tenant-y blocked",
			url:      "https://salesforce.com/tenant-y/api/data",
			pattern:  "https://salesforce.com/tenant-x/*",
			expected: false,
		},
		{
			name:     "salesforce tenant-x root path",
			url:      "https://salesforce.com/tenant-x/",
			pattern:  "https://salesforce.com/tenant-x/*",
			expected: true,
		},

		// Tenant ID in middle of path
		{
			name:     "api with tenant in path",
			url:      "https://api.example.com/v1/tenants/tenant-123/users",
			pattern:  "https://api.example.com/*/tenants/tenant-123/*",
			expected: true,
		},
		{
			name:     "api with different tenant blocked",
			url:      "https://api.example.com/v1/tenants/tenant-456/users",
			pattern:  "https://api.example.com/*/tenants/tenant-123/*",
			expected: false,
		},

		// Customer subdomain pattern
		{
			name:     "customer subdomain allowed",
			url:      "https://acme-corp.example.com/api/data",
			pattern:  "https://acme-corp.example.com/*",
			expected: true,
		},
		{
			name:     "different customer subdomain blocked",
			url:      "https://other-corp.example.com/api/data",
			pattern:  "https://acme-corp.example.com/*",
			expected: false,
		},

		// Complex tenant patterns
		{
			name:     "org and tenant in path",
			url:      "https://api.saas.com/orgs/org-123/tenants/tenant-456/resources",
			pattern:  "https://api.saas.com/orgs/org-123/tenants/tenant-456/*",
			expected: true,
		},
		{
			name:     "org matches but tenant different",
			url:      "https://api.saas.com/orgs/org-123/tenants/tenant-789/resources",
			pattern:  "https://api.saas.com/orgs/org-123/tenants/tenant-456/*",
			expected: false,
		},

		// Wildcard tenant patterns
		{
			name:     "any tenant under specific org",
			url:      "https://api.saas.com/orgs/org-123/tenants/any-tenant-id/data",
			pattern:  "https://api.saas.com/orgs/org-123/*",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := matchesURLPattern(tt.url, tt.pattern)
			if result != tt.expected {
				t.Errorf("matchesURLPattern(%q, %q) = %v, want %v", tt.url, tt.pattern, result, tt.expected)
			}
		})
	}
}
