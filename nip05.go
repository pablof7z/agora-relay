package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/fiatjaf/khatru"
	"github.com/nbd-wtf/go-nostr"
	"github.com/puzpuzpuz/xsync/v3"
)

type NIP05Manager struct {
	config *Config

	// Map of normalized name -> pubkey
	names *xsync.MapOf[string, string]

	mu sync.RWMutex
}

type NIP05Response struct {
	Names  map[string]string `json:"names"`
	Relays map[string][]string `json:"relays,omitempty"`
}

type Kind0Content struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	NIP05       string `json:"nip05"`
	// Other fields we don't need but might be present
}

func NewNIP05Manager(config *Config) *NIP05Manager {
	return &NIP05Manager{
		config: config,
		names:  xsync.NewMapOf[string, string](),
	}
}

// normalizeName converts a name to lowercase for case-insensitive lookup
func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// HandleKind0Event processes a kind 0 metadata event and registers the name
func (nm *NIP05Manager) HandleKind0Event(ctx context.Context, event *nostr.Event) {
	if event.Kind != 0 {
		return
	}

	// Parse the content JSON
	var content Kind0Content
	if err := json.Unmarshal([]byte(event.Content), &content); err != nil {
		log.Printf("Failed to parse kind 0 content from %s: %v", event.PubKey, err)
		return
	}

	// Parse the NIP-05 identifier if present
	if content.NIP05 != "" {
		// Extract the local part (before @)
		parts := strings.Split(content.NIP05, "@")
		if len(parts) == 2 {
			localPart := parts[0]
			// domain := parts[1]

			// TODO: Optionally validate that domain matches relay domain

			normalizedName := normalizeName(localPart)
			nm.names.Store(normalizedName, event.PubKey)
			log.Printf("Registered NIP-05 name: %s -> %s (from %s)", normalizedName, event.PubKey, content.NIP05)
			return
		}
	}

	// Fallback: Try display_name first, fall back to name
	name := content.DisplayName
	if name == "" {
		name = content.Name
	}

	if name == "" {
		log.Printf("Kind 0 event from %s has no name or nip05", event.PubKey)
		return
	}

	normalizedName := normalizeName(name)

	// Store the mapping
	nm.names.Store(normalizedName, event.PubKey)
	log.Printf("Registered NIP-05 name: %s -> %s (from name field)", normalizedName, event.PubKey)
}

// GetPubkey returns the pubkey for a given name
func (nm *NIP05Manager) GetPubkey(name string) (string, bool) {
	normalizedName := normalizeName(name)
	return nm.names.Load(normalizedName)
}

// ServeHTTP handles NIP-05 requests at /.well-known/nostr.json
func (nm *NIP05Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only accept GET requests
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Get the name query parameter
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "Missing 'name' parameter", http.StatusBadRequest)
		return
	}

	// Look up the pubkey
	pubkey, found := nm.GetPubkey(name)
	if !found {
		// Return empty response for unknown names
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(NIP05Response{
			Names: map[string]string{},
		})
		return
	}

	// Build the relay URL
	relayURL := nm.getRelayURL(r)

	// Return the NIP-05 response
	response := NIP05Response{
		Names: map[string]string{
			normalizeName(name): pubkey,
		},
		Relays: map[string][]string{
			pubkey: {relayURL},
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	json.NewEncoder(w).Encode(response)

	log.Printf("NIP-05 lookup: %s -> %s", name, pubkey)
}

// getRelayURL constructs the relay WebSocket URL from the HTTP request
func (nm *NIP05Manager) getRelayURL(r *http.Request) string {
	scheme := "wss"
	if r.TLS == nil {
		scheme = "ws"
	}

	host := r.Host
	if host == "" {
		host = nm.config.Server.Host
		if nm.config.Server.Port != 80 && nm.config.Server.Port != 443 {
			host = fmt.Sprintf("%s:%d", host, nm.config.Server.Port)
		}
	}

	return scheme + "://" + host
}

// LoadExistingMetadata loads existing kind 0 events from the relay storage
func (nm *NIP05Manager) LoadExistingMetadata(ctx context.Context, relay *khatru.Relay) error {
	log.Println("Loading existing kind 0 metadata events for NIP-05...")

	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Kinds: []int{0},
			Limit: 10000, // Load up to 10k profiles
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			log.Printf("Failed to query kind 0 events: %v", err)
			continue
		}

		if ch == nil {
			continue
		}

		count := 0
		for event := range ch {
			nm.HandleKind0Event(ctx, event)
			count++
		}

		log.Printf("Loaded %d kind 0 events for NIP-05", count)
		break
	}

	return nil
}

// GetStats returns statistics about registered names
func (nm *NIP05Manager) GetStats() map[string]interface{} {
	count := 0
	nm.names.Range(func(key string, value string) bool {
		count++
		return true
	})

	return map[string]interface{}{
		"registered_names": count,
	}
}
