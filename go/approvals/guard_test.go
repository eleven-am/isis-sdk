package approvals

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestApprovalGuardVectors(t *testing.T) {
	var vectors struct {
		Digests   []struct{ Action, Version, Arguments, Digest string }
		Deadlines []struct {
			Now      int64 `json:"now_ms"`
			Deadline int64 `json:"deadline_ms"`
			Live     bool
		}
		Poll []struct {
			Response string
			Interval int
			Next     int `json:"next_interval"`
			Status   Status
		}
	}
	raw, err := os.ReadFile("../../spec/vectors/v1/approval_guard.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Digests {
		got, err := ActionDigest(vector.Action, vector.Version, []byte(vector.Arguments))
		if err != nil || got != vector.Digest {
			t.Errorf("digest %s/%s = %q, want %q (error %v)", vector.Action, vector.Version, got, vector.Digest, err)
		}
	}
	for _, vector := range vectors.Deadlines {
		if live(time.UnixMilli(vector.Deadline), time.UnixMilli(vector.Now)) != vector.Live {
			t.Errorf("wrong deadline at %d", vector.Now)
		}
	}
	for _, vector := range vectors.Poll {
		status, interval := pollDisposition(vector.Response, time.Duration(vector.Interval)*time.Second)
		if status != vector.Status || interval != time.Duration(vector.Next)*time.Second {
			t.Errorf("poll %s = %s/%v", vector.Response, status, interval)
		}
	}
}
