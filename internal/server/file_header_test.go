package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stainless-api/mcp-front/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fileTokenSecret = "k8s-token-secret-value"

var staticHeaders = map[string]string{"X-Static": "static-value"}

func fileHeaderConfig(url string, transport config.MCPClientType, path string) *config.MCPClientConfig {
	return &config.MCPClientConfig{
		TransportType: transport,
		URL:           url,
		Timeout:       5 * time.Second,
		Headers:       staticHeaders,
		FileHeaders:   map[string]config.FileHeader{"Authorization": {Path: path, Prefix: "Bearer "}},
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buffer
}

func writeToken(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

var fileHeaderTransports = []struct {
	name      string
	transport config.MCPClientType
	method    string
	path      string
	suffix    string
}{
	{"streamable POST", config.MCPClientTypeStreamable, http.MethodPost, "/svc/mcp", ""},
	{"streamable GET", config.MCPClientTypeStreamable, http.MethodGet, "/svc/mcp", ""},
	{"sse message", config.MCPClientTypeSSE, http.MethodPost, "/svc/message", "/sse"},
	{"sse GET", config.MCPClientTypeSSE, http.MethodGet, "/svc/sse", "/sse"},
}

func TestFileHeaderReachesBackendAndOverridesInboundHeader(t *testing.T) {
	tokenPath := writeToken(t, "  "+fileTokenSecret+"\n")

	for _, tc := range fileHeaderTransports {
		t.Run(tc.name, func(t *testing.T) {
			backend, seen := recordingBackend(t)
			serverConfig := fileHeaderConfig(backend.URL+tc.suffix, tc.transport, tokenPath)
			serverConfig.FileHeaders["X-Backend-Token"] = config.FileHeader{Path: tokenPath}
			h := createTestMCPHandler("svc", serverConfig)

			rec := serve(h, tc.method, tc.path, "alice@example.com", map[string]string{
				"Accept":          "text/event-stream",
				"Authorization":   "Bearer attacker",
				"X-Backend-Token": "attacker",
			})
			require.Equal(t, http.StatusOK, rec.Code)
			got := seen()
			require.Len(t, got, 1)
			assert.Equal(t, "Bearer "+fileTokenSecret, got[0].auth)
			assert.Equal(t, fileTokenSecret, got[0].backendToken)
		})
	}
}

func TestFileHeaderFailsClosed(t *testing.T) {
	paths := map[string]string{
		"missing file": filepath.Join(t.TempDir(), "absent"),
		"empty file":   writeToken(t, "\n"),
	}
	for fileCase, path := range paths {
		for _, tc := range fileHeaderTransports {
			t.Run(fileCase+"/"+tc.name, func(t *testing.T) {
				logs := captureLogs(t)
				backend, seen := recordingBackend(t)
				h := createTestMCPHandler("svc", fileHeaderConfig(backend.URL+tc.suffix, tc.transport, path))

				rec := serve(h, tc.method, tc.path, "alice@example.com", map[string]string{
					"Accept":        "text/event-stream",
					"Authorization": "Bearer attacker",
				})
				assert.Equal(t, http.StatusBadGateway, rec.Code)
				assert.Empty(t, seen(), "backend must not be contacted without the header")
				assert.NotContains(t, rec.Body.String(), path)
				assert.Contains(t, logs.String(), "Authorization")
				assert.Contains(t, logs.String(), path)
			})
		}
	}
}

func TestFileHeaderValueNeverLogged(t *testing.T) {
	logs := captureLogs(t)
	tokenPath := writeToken(t, fileTokenSecret)

	for _, tc := range fileHeaderTransports {
		backend, _ := recordingBackend(t)
		h := createTestMCPHandler("svc", fileHeaderConfig(backend.URL+tc.suffix, tc.transport, tokenPath))
		serve(h, tc.method, tc.path, "alice@example.com", map[string]string{"Accept": "text/event-stream"})
	}

	require.Contains(t, logs.String(), "Authorization", "header names are still logged")
	assert.NotContains(t, logs.String(), fileTokenSecret)
	assert.NotContains(t, logs.String(), "static-value")
}

func TestOtherHeaderFormsUnaffectedByFileHeaders(t *testing.T) {
	tokenPath := writeToken(t, fileTokenSecret)
	backend, seen := recordingBackend(t)
	serverConfig := userEmailConfig(backend.URL, config.MCPClientTypeStreamable)
	serverConfig.FileHeaders = map[string]config.FileHeader{"X-File": {Path: tokenPath}}
	h := createTestMCPHandler("svc", serverConfig)

	rec := serve(h, http.MethodPost, "/svc/mcp", "alice@example.com", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	got := seen()
	require.Len(t, got, 1)
	assert.Equal(t, seenHeaders{email: "alice@example.com", auth: "Bearer service-key"}, got[0])
}
