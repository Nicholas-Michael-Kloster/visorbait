package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func loadEmbeddedTestDB(t *testing.T) *DB {
	t.Helper()
	data, err := embeddedFleets.ReadFile("data/fleets.json")
	if err != nil {
		t.Fatalf("read embedded fleets: %v", err)
	}
	var db DB
	if err := json.Unmarshal(data, &db); err != nil {
		t.Fatalf("unmarshal fleets: %v", err)
	}
	return &db
}

func TestEmbeddedDBLoadsAS63949(t *testing.T) {
	db := loadEmbeddedTestDB(t)
	if len(db.Fleets) != 1 || db.Fleets[0].Name != "AS63949" {
		t.Fatalf("unexpected embedded fleets: %+v", db.Fleets)
	}
	if len(db.Fleets[0].Markers) != 3 || len(db.Fleets[0].ASNs) != 1 {
		t.Fatalf("unexpected AS63949 signature counts: %+v", db.Fleets[0])
	}
}

func TestClassifyAllSignalTiers(t *testing.T) {
	baitBody := `{"salt":"wW0sffoqsk.EM","banner":"VULNERABLE -version","app":"dizquetv"}`
	sum := sha256.Sum256([]byte(baitBody))
	baitHash := hex.EncodeToString(sum[:])

	db := &DB{
		Version: "0.1",
		Fleets: []Fleet{
			{
				Name:       "TEST-FLEET",
				Markers:    []string{"wW0sffoqsk.EM", "VULNERABLE -version", "dizquetv"},
				BodyHashes: []string{baitHash},
				ASNs:       []string{"AS63949"},
				IPs:        []string{"203.0.113.55"},
			},
		},
	}

	// Empty input -> nil
	if m := classify(db, "", "", ""); m != nil {
		t.Fatalf("expected nil on empty input, got %+v", m)
	}

	// Clean input -> nil
	if m := classify(db, `{"status":"ok"}`, "203.0.113.1", "AS64512"); m != nil {
		t.Fatalf("expected nil on clean input, got %+v", m)
	}

	// Single marker is below the 2-marker threshold -> nil
	if m := classify(db, `contains only dizquetv once`, "", ""); m != nil {
		t.Fatalf("expected nil on single marker, got %+v", m)
	}

	// 2+ markers -> medium
	mMed := classify(db, `has wW0sffoqsk.EM and VULNERABLE -version`, "", "")
	if mMed == nil || mMed.Confidence != "medium" || mMed.Fleet != "TEST-FLEET" {
		t.Fatalf("expected medium confidence on 2 markers, got %+v", mMed)
	}

	// Exact body hash -> high
	mHash := classify(db, baitBody, "", "")
	if mHash == nil || mHash.Confidence != "high" || !contains(mHash.Reasons, "body-hash-exact") {
		t.Fatalf("expected high confidence on body hash, got %+v", mHash)
	}

	// Known IP -> high
	mIP := classify(db, "", "203.0.113.55", "")
	if mIP == nil || mIP.Confidence != "high" || !contains(mIP.Reasons, "ip-known") {
		t.Fatalf("expected high confidence on known IP, got %+v", mIP)
	}

	// ASN only -> low (case-insensitive)
	mASN := classify(db, "", "", "as63949")
	if mASN == nil || mASN.Confidence != "low" || !contains(mASN.Reasons, "asn-match") {
		t.Fatalf("expected low confidence on ASN only, got %+v", mASN)
	}
}
