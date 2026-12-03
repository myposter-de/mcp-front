package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// FileHeader is a header value read from a file on each request, e.g. a rotating projected Kubernetes token.
type FileHeader struct {
	Path   string
	Prefix string
}

// splitFileHeaders separates {"$file": ...} header references from the other header values.
func splitFileHeaders(raw map[string]json.RawMessage) (map[string]json.RawMessage, map[string]FileHeader, error) {
	plain := make(map[string]json.RawMessage, len(raw))
	files := make(map[string]FileHeader)
	for name, item := range raw {
		var reference map[string]string
		path, isFile := "", false
		if json.Unmarshal(item, &reference) == nil {
			path, isFile = reference["$file"]
		}
		if !isFile {
			plain[name] = item
			continue
		}
		for key := range reference {
			if key != "$file" && key != "prefix" {
				return nil, nil, fmt.Errorf("key %s: unknown key %q in $file reference (allowed: $file, prefix)", name, key)
			}
		}
		if strings.TrimSpace(path) == "" {
			return nil, nil, fmt.Errorf("key %s: $file path must not be empty", name)
		}
		files[name] = FileHeader{Path: path, Prefix: reference["prefix"]}
	}
	return plain, files, nil
}

// Resolve returns the prefixed, whitespace-trimmed file content; errors never include the content.
func (f FileHeader) Resolve() (string, error) {
	content, err := os.ReadFile(f.Path)
	if err != nil {
		return "", fmt.Errorf("reading header file: %w", err)
	}
	value := strings.TrimSpace(string(content))
	if value == "" {
		return "", errors.New("header file is empty")
	}
	return f.Prefix + value, nil
}

// ResolveHeaders returns the static headers plus every file-backed header; it fails closed if any file cannot be read.
func (c *MCPClientConfig) ResolveHeaders() (map[string]string, error) {
	if len(c.FileHeaders) == 0 {
		return c.Headers, nil
	}
	headers := make(map[string]string, len(c.Headers)+len(c.FileHeaders))
	for name, value := range c.Headers {
		headers[name] = value
	}
	for name, fileHeader := range c.FileHeaders {
		value, err := fileHeader.Resolve()
		if err != nil {
			return nil, fmt.Errorf("header %s from file %s: %w", name, fileHeader.Path, err)
		}
		headers[name] = value
	}
	return headers, nil
}
