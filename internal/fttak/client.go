package fttak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mattronix/ft-cot-gateway/internal/config"
)

// Client talks to the FrostTak server's gateway + CoT ingest APIs.
type Client struct {
	server string // base URL, no trailing slash
	apiKey string
	http   *http.Client
}

// New constructs a client for the given server base URL and API key.
func New(server, apiKey string) *Client {
	return &Client{
		server: strings.TrimRight(server, "/"),
		apiKey: apiKey,
		http:   &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *Client) url(path string) string {
	return c.server + path
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-API-Key", c.apiKey)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, respBody, nil
}

// RegisterRequest is the body for POST /api/gateways/register.
type RegisterRequest struct {
	Type    string `json:"type"`
	Version string `json:"version"`
	Host    string `json:"host"`
}

// Register announces this gateway to FrostTak.
func (c *Client) Register(ctx context.Context, version, host string) error {
	body, _ := json.Marshal(RegisterRequest{Type: "meshtastic", Version: version, Host: host})
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/register", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("register: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// GetConfig fetches this gateway's remote config. A 404 or empty body yields
// defaults with (found=false).
func (c *Client) GetConfig(ctx context.Context) (cfg config.Remote, found bool, err error) {
	code, resp, err := c.do(ctx, http.MethodGet, "/api/gateways/config", "", nil)
	if err != nil {
		return config.Defaults(), false, err
	}
	if code == http.StatusNotFound {
		r := config.Defaults()
		return r, false, nil
	}
	if code < 200 || code >= 300 {
		return config.Defaults(), false, fmt.Errorf("config: HTTP %d: %s", code, truncate(resp))
	}
	trimmed := strings.TrimSpace(string(resp))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return config.Defaults(), false, nil
	}
	var r config.Remote
	if err := json.Unmarshal(resp, &r); err != nil {
		return config.Defaults(), false, fmt.Errorf("config: parse: %w", err)
	}
	r.ApplyDefaults()
	return r, true, nil
}

// HeartbeatDetail is the nested detail object in a heartbeat.
type HeartbeatDetail struct {
	Connection string `json:"connection"`
	Nodes      int    `json:"nodes"`
	Connected  bool   `json:"connected"`
	LastError  string `json:"lastError,omitempty"`
}

type heartbeatRequest struct {
	Status  string          `json:"status"`
	Version string          `json:"version"`
	Detail  HeartbeatDetail `json:"detail"`
}

// Heartbeat reports liveness + status to FrostTak.
func (c *Client) Heartbeat(ctx context.Context, version string, detail HeartbeatDetail) error {
	body, _ := json.Marshal(heartbeatRequest{Status: "online", Version: version, Detail: detail})
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/heartbeat", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("heartbeat: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// PostCoT submits a raw CoT XML event to the ingest endpoint. The server
// derives the channel from the API-key principal's grants.
func (c *Client) PostCoT(ctx context.Context, xml string) error {
	code, resp, err := c.do(ctx, http.MethodPost, "/api/cot", "application/xml", []byte(xml))
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("cot: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}
