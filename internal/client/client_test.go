package client

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stainless-api/mcp-front/internal/config"
	"github.com/stainless-api/mcp-front/internal/testutil"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestStripInboundHeaders(t *testing.T) {
	mockClient := new(testutil.MockMCPClient)
	mockClient.On("CallTool", mock.Anything, mock.MatchedBy(func(req mcp.CallToolRequest) bool {
		return req.Header == nil && req.Params.Name == "query"
	})).Return(&mcp.CallToolResult{}, nil)

	handler := stripInboundHeaders(mockClient)
	request := mcp.CallToolRequest{}
	request.Params.Name = "query"
	request.Header = http.Header{"Accept-Encoding": []string{"gzip, deflate"}, "Cookie": []string{"session=abc"}}

	if _, err := handler(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	mockClient.AssertExpectations(t)
}

func TestDefaultTransportCreatorRejectsFileHeaders(t *testing.T) {
	for _, transportType := range []config.MCPClientType{config.MCPClientTypeStreamable, config.MCPClientTypeSSE} {
		t.Run(string(transportType), func(t *testing.T) {
			_, err := DefaultTransportCreator(&config.MCPClientConfig{
				TransportType: transportType,
				URL:           "http://backend/mcp",
				Timeout:       time.Second,
				FileHeaders:   map[string]config.FileHeader{"Authorization": {Path: "/var/run/token"}},
			})
			require.ErrorContains(t, err, "$file headers are not supported")
		})
	}
}
