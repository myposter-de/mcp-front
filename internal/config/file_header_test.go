package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTokenFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestFileHeaderResolve(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		prefix   string
		expected string
		wantErr  string
	}{
		{name: "plain", content: "abc", expected: "abc"},
		{name: "prefix", content: "abc", prefix: "Bearer ", expected: "Bearer abc"},
		{name: "trims whitespace and newline", content: "  abc\n\t\n", prefix: "Bearer ", expected: "Bearer abc"},
		{name: "empty file", content: "", wantErr: "header file is empty"},
		{name: "whitespace only file", content: " \n", wantErr: "header file is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FileHeader{Path: writeTokenFile(t, tc.content), Prefix: tc.prefix}.Resolve()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, got)
		})
	}
}

func TestFileHeaderMissingFile(t *testing.T) {
	_, err := FileHeader{Path: filepath.Join(t.TempDir(), "absent")}.Resolve()
	require.ErrorContains(t, err, "reading header file")
}

func TestFileHeaderPicksUpRotation(t *testing.T) {
	path := writeTokenFile(t, "first")
	header := FileHeader{Path: path}

	got, err := header.Resolve()
	require.NoError(t, err)
	assert.Equal(t, "first", got)

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	got, err = header.Resolve()
	require.NoError(t, err)
	assert.Equal(t, "second", got)

	require.NoError(t, os.WriteFile(path, nil, 0o600))
	_, err = header.Resolve()
	require.Error(t, err, "an emptied file fails closed instead of reusing the old token")
}

func TestParseFileHeaders(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr string
		want    map[string]FileHeader
		static  map[string]string
	}{
		{
			name:   "file with prefix next to other forms",
			body:   `"headers":{"Authorization":{"$file":"/var/run/t","prefix":"Bearer "},"X-Static":"v"}`,
			want:   map[string]FileHeader{"Authorization": {Path: "/var/run/t", Prefix: "Bearer "}},
			static: map[string]string{"X-Static": "v"},
		},
		{name: "empty path", body: `"headers":{"A":{"$file":""}}`, wantErr: "must not be empty"},
		{name: "blank path", body: `"headers":{"A":{"$file":"  "}}`, wantErr: "must not be empty"},
		{name: "unknown key", body: `"headers":{"A":{"$file":"/x","suffix":"y"}}`, wantErr: "unknown key"},
		{name: "rejected with reexposeSSE", body: `"reexposeSSE":true,"headers":{"A":{"$file":"/x"}}`, wantErr: "reexposeSSE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg MCPClientConfig
			err := json.Unmarshal([]byte(`{"transportType":"streamable-http","url":"http://x",`+tc.body+`}`), &cfg)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.FileHeaders)
			assert.Equal(t, tc.static, cfg.Headers)
		})
	}
}

func TestFileReferenceRejectedOutsideHeaders(t *testing.T) {
	_, err := ParseConfigValue(json.RawMessage(`{"$file":"/x"}`))
	require.ErrorContains(t, err, "only supported in headers")
}

func TestResolveHeadersErrorNamesHeaderAndPathNotValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent")
	cfg := &MCPClientConfig{FileHeaders: map[string]FileHeader{"Authorization": {Path: path}}}
	_, err := cfg.ResolveHeaders()
	require.ErrorContains(t, err, "Authorization")
	require.ErrorContains(t, err, path)
}
