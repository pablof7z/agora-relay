package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

func TestNIP05Registration(t *testing.T) {
	config := &Config{
		Server: ServerConfig{
			Host: "localhost",
			Port: 3334,
		},
	}

	nip05Mgr := NewNIP05Manager(config)

	// Create a kind 0 event with a name
	_, data, _ := nip19.Decode(testPrivKey1)
	sk := data.(string)
	pubkey1, _ := nostr.GetPublicKey(sk)

	evt := &nostr.Event{
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      0,
		Content:   `{"name":"PABLOF7z","display_name":"PABLOF7z"}`,
		Tags:      nostr.Tags{},
		PubKey:    pubkey1,
	}
	evt.Sign(sk)

	// Handle the event
	ctx := context.Background()
	nip05Mgr.HandleKind0Event(ctx, evt)

	// Verify the name was registered
	retrievedPubkey, found := nip05Mgr.GetPubkey("pablof7z")
	if !found {
		t.Error("Expected to find registered name")
	}

	if retrievedPubkey != pubkey1 {
		t.Errorf("Expected pubkey %s, got %s", pubkey1, retrievedPubkey)
	}

	// Test case insensitivity
	retrievedPubkey2, found2 := nip05Mgr.GetPubkey("PABLOF7Z")
	if !found2 {
		t.Error("Expected case-insensitive lookup to work")
	}

	if retrievedPubkey2 != pubkey1 {
		t.Errorf("Expected pubkey %s, got %s", pubkey1, retrievedPubkey2)
	}
}

func TestNIP05HTTPEndpoint(t *testing.T) {
	config := &Config{
		Server: ServerConfig{
			Host: "localhost",
			Port: 3334,
		},
	}

	nip05Mgr := NewNIP05Manager(config)

	// Register a name
	_, data, _ := nip19.Decode(testPrivKey1)
	sk := data.(string)
	pubkey1, _ := nostr.GetPublicKey(sk)

	evt := &nostr.Event{
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      0,
		Content:   `{"name":"alice"}`,
		Tags:      nostr.Tags{},
		PubKey:    pubkey1,
	}
	evt.Sign(sk)

	ctx := context.Background()
	nip05Mgr.HandleKind0Event(ctx, evt)

	// Test HTTP endpoint
	req := httptest.NewRequest("GET", "/.well-known/nostr.json?name=alice", nil)
	w := httptest.NewRecorder()

	nip05Mgr.ServeHTTP(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	var nip05Resp NIP05Response
	if err := json.NewDecoder(resp.Body).Decode(&nip05Resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if nip05Resp.Names["alice"] != pubkey1 {
		t.Errorf("Expected pubkey %s, got %s", pubkey1, nip05Resp.Names["alice"])
	}

	// Check that relays are included
	if len(nip05Resp.Relays[pubkey1]) == 0 {
		t.Error("Expected relay URLs in response")
	}
}

func TestNIP05HTTPEndpointNotFound(t *testing.T) {
	config := &Config{
		Server: ServerConfig{
			Host: "localhost",
			Port: 3334,
		},
	}

	nip05Mgr := NewNIP05Manager(config)

	// Test HTTP endpoint for non-existent name
	req := httptest.NewRequest("GET", "/.well-known/nostr.json?name=nonexistent", nil)
	w := httptest.NewRecorder()

	nip05Mgr.ServeHTTP(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	var nip05Resp NIP05Response
	if err := json.NewDecoder(resp.Body).Decode(&nip05Resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if len(nip05Resp.Names) != 0 {
		t.Error("Expected empty names map for non-existent name")
	}
}

func TestNIP05DisplayNamePriority(t *testing.T) {
	config := &Config{
		Server: ServerConfig{
			Host: "localhost",
			Port: 3334,
		},
	}

	nip05Mgr := NewNIP05Manager(config)

	_, data, _ := nip19.Decode(testPrivKey1)
	sk := data.(string)
	pubkey1, _ := nostr.GetPublicKey(sk)

	// Test display_name takes priority over name
	evt := &nostr.Event{
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      0,
		Content:   `{"name":"alice","display_name":"AliceWonderland"}`,
		Tags:      nostr.Tags{},
		PubKey:    pubkey1,
	}
	evt.Sign(sk)

	ctx := context.Background()
	nip05Mgr.HandleKind0Event(ctx, evt)

	// Should be registered under display_name
	retrievedPubkey, found := nip05Mgr.GetPubkey("alicewonderland")
	if !found {
		t.Error("Expected to find registered display_name")
	}

	if retrievedPubkey != pubkey1 {
		t.Errorf("Expected pubkey %s, got %s", pubkey1, retrievedPubkey)
	}

	// Should NOT be registered under plain name when display_name is present
	_, found = nip05Mgr.GetPubkey("alice")
	if found {
		t.Error("Should not find plain name when display_name is used")
	}
}
