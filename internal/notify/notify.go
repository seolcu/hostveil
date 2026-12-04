// Package notify delivers opt-in webhook notifications when a scan detects
// drift or high-severity findings. Nothing in this package contacts the
// network unless the operator explicitly supplies a webhook URL.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/model"
)

// Mode controls when a notification is sent after a scan.
type Mode string

const (
	ModeDrift  Mode = "drift"
	ModeHigh   Mode = "high"
	ModeAlways Mode = "always"
)

// ParseMode validates a --notify-on value.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ModeDrift:
		return ModeDrift, nil
	case ModeHigh:
		return ModeHigh, nil
	case ModeAlways:
		return ModeAlways, nil
	default:
		return "", fmt.Errorf("unknown --notify-on mode %q (want drift, high or always)", s)
	}
}

// ShouldSend reports whether a scan result satisfies the requested mode.
func ShouldSend(mode Mode, report model.Report, delta model.Delta) bool {
	switch mode {
	case ModeAlways:
		return true
	case ModeHigh:
		for _, f := range report.Findings {
			if f.Active() && f.Severity == model.SeverityHigh {
				return true
			}
		}
		return false
	default: // ModeDrift
		return len(delta.New) > 0 || len(delta.Changed) > 0
	}
}

// Payload is the structured body sent to generic JSON webhooks.
type Payload struct {
	Host    string   `json:"host"`
	Score   int      `json:"score"`
	High    int      `json:"high"`
	New     []string `json:"new,omitempty"`
	Changed []string `json:"changed,omitempty"`
	Summary string   `json:"summary"`
}

// Send posts a scan summary to rawURL. The payload shape adapts automatically
// for Discord, Slack, Gotify, and ntfy endpoints, falling back to generic JSON.
func Send(ctx context.Context, client *http.Client, rawURL, host string, report model.Report, delta model.Delta) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid notification URL %q (want http:// or https://)", rawURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	p := buildPayload(host, report, delta)
	title := fmt.Sprintf("Hostveil: %s (score %d/100)", p.Host, p.Score)

	var body []byte
	contentType := "application/json"
	headers := map[string]string{}

	lowHost := strings.ToLower(u.Host)
	lowPath := strings.ToLower(u.Path)
	switch {
	case (lowHost == "discord.com" || lowHost == "discordapp.com") && strings.Contains(lowPath, "/api/webhooks/"):
		body, err = json.Marshal(map[string]string{"content": title + "\n" + p.Summary})
	case lowHost == "hooks.slack.com":
		body, err = json.Marshal(map[string]string{"text": title + "\n" + p.Summary})
	case strings.HasSuffix(lowPath, "/message") && u.Query().Get("token") != "":
		body, err = json.Marshal(map[string]any{"title": title, "message": p.Summary, "priority": 5})
	case lowHost == "ntfy.sh" || strings.HasPrefix(lowHost, "ntfy."):
		body = []byte(p.Summary)
		contentType = "text/plain; charset=utf-8"
		headers["Title"] = title
	default:
		body, err = json.Marshal(p)
	}
	if err != nil {
		return fmt.Errorf("encoding notification payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building notification request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sending notification: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notification webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func buildPayload(host string, report model.Report, delta model.Delta) Payload {
	if host == "" {
		host = "unknown-host"
	}
	high := 0
	for _, f := range report.Findings {
		if f.Active() && f.Severity == model.SeverityHigh {
			high++
		}
	}
	var newIDs []string
	for _, f := range delta.New {
		newIDs = append(newIDs, f.ID)
	}
	var changedIDs []string
	for _, c := range delta.Changed {
		changedIDs = append(changedIDs, c.Current.ID)
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("Score: %d/100, HIGH active: %d", report.Score.Overall, high))
	if len(newIDs) > 0 {
		parts = append(parts, "New: "+strings.Join(newIDs, ", "))
	}
	if len(changedIDs) > 0 {
		parts = append(parts, "Changed: "+strings.Join(changedIDs, ", "))
	}
	return Payload{
		Host:    host,
		Score:   int(report.Score.Overall),
		High:    high,
		New:     newIDs,
		Changed: changedIDs,
		Summary: strings.Join(parts, " | "),
	}
}
