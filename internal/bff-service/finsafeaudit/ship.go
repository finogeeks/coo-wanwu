package finsafeaudit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/UnicomAI/wanwu/internal/bff-service/config"
	"github.com/UnicomAI/wanwu/pkg/log"
)

const (
	shipInterval = 2 * time.Second
	postTimeout  = 10 * time.Second
)

// Start tails proxy JSONL and POSTs new lines to the audit daemon.
// An empty directory or a down daemon does not affect model requests.
func Start(cfg config.FinSAFEAuditConfig) {
	if cfg.JsonlDir == "" || cfg.Upstream == "" || cfg.BearerToken == "" {
		return
	}
	endpoint, err := eventsURL(cfg.Upstream)
	if err != nil {
		log.Errorf("finsafe audit shipper disabled: %v", err)
		return
	}
	taskID := cfg.TaskID
	if taskID == "" {
		taskID = "wanwu-sandbox"
	}
	if !safeID(taskID) {
		log.Errorf("finsafe audit shipper disabled: task_id %q is not a safe id", taskID)
		return
	}
	go loop(cfg.JsonlDir, endpoint, cfg.BearerToken, taskID)
}

func loop(dir, endpoint, token, taskID string) {
	client := &http.Client{Timeout: postTimeout}
	log.Infof("finsafe audit shipper reading %s", dir)
	for {
		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Warnf("finsafe audit shipper cannot read %s: %v", dir, err)
		} else {
			for _, entry := range entries {
				name := entry.Name()
				if entry.IsDir() || !strings.HasSuffix(name, ".jsonl") {
					continue
				}
				agentID := strings.TrimSuffix(name, ".jsonl")
				if !safeID(agentID) {
					continue
				}
				path := filepath.Join(dir, name)
				if err := drainFile(client, path, endpoint, token, taskID, agentID); err != nil {
					log.Warnf("finsafe audit shipper %s: %v", name, err)
				}
			}
		}
		time.Sleep(shipInterval)
	}
}

func drainFile(client *http.Client, path, endpoint, token, taskID, agentID string) error {
	offset, err := readOffset(path)
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < offset {
		log.Warnf("finsafe audit log %s shrank, rereading from the start", filepath.Base(path))
		offset = 0
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	rest, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil
		}
		rawLine := rest[:nl+1]
		rest = rest[nl+1:]
		line := bytes.TrimSpace(rawLine)
		next := offset + int64(len(rawLine))
		if len(line) == 0 {
			offset = next
			if err := writeOffset(path, offset); err != nil {
				return err
			}
			continue
		}
		eventID := fmt.Sprintf("%s-%d", agentID, offset)
		if !json.Valid(line) || !safeID(eventID) {
			log.Warnf("finsafe audit shipper skipped a malformed line in %s at %d", agentID, offset)
			offset = next
			if err := writeOffset(path, offset); err != nil {
				return err
			}
			continue
		}
		switch err := postEvent(client, endpoint, token, taskID, agentID, eventID, line); {
		case err == nil || err == errSkip:
			offset = next
			if err := writeOffset(path, offset); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

var errSkip = fmt.Errorf("skip audit line")

func postEvent(client *http.Client, endpoint, token, taskID, agentID, eventID string, record []byte) error {
	body, err := json.Marshal(map[string]any{
		"task_id":  taskID,
		"agent_id": agentID,
		"events": []any{map[string]any{
			"event_id": eventID,
			"record":   json.RawMessage(record),
		}},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity:
		log.Warnf("finsafe audit shipper dropped %s: http %d", eventID, resp.StatusCode)
		return errSkip
	default:
		return fmt.Errorf("audit ingest http %d", resp.StatusCode)
	}
}

func eventsURL(raw string) (string, error) {
	target, err := url.Parse(raw)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
		return "", fmt.Errorf("upstream %q is not an http(s) origin", raw)
	}
	return strings.TrimRight(raw, "/") + "/v1/audit/events", nil
}

func safeID(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_.:-/", r) {
			return false
		}
	}
	return true
}

func offsetPath(jsonl string) string {
	return jsonl + ".offset"
}

func readOffset(jsonl string) (int64, error) {
	raw, err := os.ReadFile(offsetPath(jsonl))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var offset int64
	if _, err := fmt.Sscan(string(bytes.TrimSpace(raw)), &offset); err != nil || offset < 0 {
		return 0, nil
	}
	return offset, nil
}

func writeOffset(jsonl string, offset int64) error {
	return os.WriteFile(offsetPath(jsonl), []byte(fmt.Sprintf("%d\n", offset)), 0o600)
}
