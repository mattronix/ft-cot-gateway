package config

import (
	"encoding/json"
	"testing"
)

func TestApplyDefaultsPreservesExplicitEmptyMeshChannels(t *testing.T) {
	var r Remote
	if err := json.Unmarshal([]byte(`{"meshChannels":[]}`), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	r.ApplyDefaults()
	if r.MeshChannels == nil {
		t.Fatal("explicit empty meshChannels became nil")
	}
	if len(r.MeshChannels) != 0 {
		t.Fatalf("explicit empty meshChannels was backfilled with %+v", r.MeshChannels)
	}
}

func TestApplyDefaultsBackfillsOmittedMeshChannels(t *testing.T) {
	var r Remote
	if err := json.Unmarshal([]byte(`{}`), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	r.ApplyDefaults()
	if len(r.MeshChannels) != 1 || r.MeshChannels[0].Index != 0 || r.MeshChannels[0].Channel != "Cyan" {
		t.Fatalf("omitted meshChannels did not receive defaults: %+v", r.MeshChannels)
	}
}
