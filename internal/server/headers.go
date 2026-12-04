package server

import (
	"net/http"

	"github.com/stainless-api/mcp-front/internal/config"
	"github.com/stainless-api/mcp-front/internal/log"
)

// copyRequestHeaders copies relevant headers from the client request to the backend request,
// excluding hop-by-hop headers (per RFC 9110) and sensitive credentials.
func copyRequestHeaders(dst, src http.Header) {
	for k, v := range src {
		switch k {
		case "Connection", "Upgrade", "Host",
			"Keep-Alive", "Transfer-Encoding", "TE", "Trailer",
			"Proxy-Authorization", "Proxy-Authenticate",
			"Authorization", "Cookie",
			"X-Mcp-User-Email",
			"Accept-Encoding":
			continue
		}
		dst[k] = v
	}
}

// applyBackendHeaders sets the configured headers on req; on failure it answers 502 without a value in logs and ok is false.
func applyBackendHeaders(w http.ResponseWriter, req *http.Request, serverConfig *config.MCPClientConfig) (names []string, ok bool) {
	headers, err := serverConfig.ResolveHeaders()
	if err != nil {
		log.LogErrorWithFields("headers", "Failed to resolve backend header", map[string]any{"error": err.Error()})
		http.Error(w, "backend credentials unavailable", http.StatusBadGateway)
		return nil, false
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return log.HeaderNames(headers), true
}
