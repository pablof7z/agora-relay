package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fiatjaf/eventstore/sqlite3"
	"github.com/fiatjaf/khatru"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// Context key for WebSocket connection (must match khatru's wsKey)
const wsKey = 0

// Test keys
const (
	testPrivKey1 = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
	testPrivKey2 = "nsec1ufnus6pju578ste3v90xd5m2decpuzpql2295m3sknqcjzyys9ls0qlc85"
	testPrivKey3 = "nsec17dpzzgc28lasdcwwxrsrvtz6sr5fgyfkeewq8l74z0ql0jukehjqx8w88p"
)

func getPubkeyFromPrivkey(sk string) string {
	prefix, data, err := nip19.Decode(sk)
	if err != nil || prefix != "nsec" {
		panic("invalid private key")
	}
	privkey, ok := data.(string)
	if !ok {
		panic("invalid private key data")
	}
	pubkey, err := nostr.GetPublicKey(privkey)
	if err != nil {
		panic(err)
	}
	return pubkey
}

func createTestRelay(t *testing.T) *khatru.Relay {
	relay := khatru.NewRelay()

	// Use in-memory SQLite for testing
	db := sqlite3.SQLite3Backend{
		DatabaseURL: ":memory:",
	}
	if err := db.Init(); err != nil {
		t.Fatalf("Failed to initialize test database: %v", err)
	}

	relay.StoreEvent = append(relay.StoreEvent, db.SaveEvent)
	relay.QueryEvents = append(relay.QueryEvents, db.QueryEvents)
	relay.DeleteEvent = append(relay.DeleteEvent, db.DeleteEvent)
	relay.ReplaceEvent = append(relay.ReplaceEvent, db.ReplaceEvent)

	// Setup basic config for testing
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}

	whitelistMgr := NewWhitelistManager(config)

	// Setup filter policies including kind 513 restriction
	setupFilterPolicies(relay, config, whitelistMgr)

	// Setup event policies including kind 514 validation (no language filter for tests)
	setupEventPolicies(relay, config, whitelistMgr, nil)

	// Setup query filtering (shadow ban for Tier 0 users)
	setupQueryFiltering(relay, whitelistMgr)

	// Setup event handlers including kind 514 whitelisting (no NIP-05 for tests)
	nip05Mgr := NewNIP05Manager(config)
	setupEventHandlers(relay, whitelistMgr, nip05Mgr)

	return relay
}

// createTestRelayWithWhitelistAccess returns both relay and whitelist manager for testing
func createTestRelayWithWhitelistAccess(t *testing.T) (*khatru.Relay, *WhitelistManager) {
	relay := khatru.NewRelay()

	// Use in-memory SQLite for testing
	db := sqlite3.SQLite3Backend{
		DatabaseURL: ":memory:",
	}
	if err := db.Init(); err != nil {
		t.Fatalf("Failed to initialize test database: %v", err)
	}

	relay.StoreEvent = append(relay.StoreEvent, db.SaveEvent)
	relay.QueryEvents = append(relay.QueryEvents, db.QueryEvents)
	relay.DeleteEvent = append(relay.DeleteEvent, db.DeleteEvent)
	relay.ReplaceEvent = append(relay.ReplaceEvent, db.ReplaceEvent)

	// Setup basic config for testing
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}

	whitelistMgr := NewWhitelistManager(config)

	// Setup filter policies including kind 513 restriction
	setupFilterPolicies(relay, config, whitelistMgr)

	// Setup event policies including kind 514 validation (no language filter for tests)
	setupEventPolicies(relay, config, whitelistMgr, nil)

	// Setup query filtering (shadow ban for Tier 0 users)
	setupQueryFiltering(relay, whitelistMgr)

	// Setup event handlers including kind 514 whitelisting (no NIP-05 for tests)
	nip05Mgr := NewNIP05Manager(config)
	setupEventHandlers(relay, whitelistMgr, nip05Mgr)

	return relay, whitelistMgr
}

func createSignedEvent(t *testing.T, kind int, content string, privkey string) *nostr.Event {
	prefix, data, err := nip19.Decode(privkey)
	if err != nil || prefix != "nsec" {
		t.Fatalf("Invalid private key: %v", err)
	}
	sk, ok := data.(string)
	if !ok {
		t.Fatalf("Invalid private key data")
	}

	evt := &nostr.Event{
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Kind:      kind,
		Content:   content,
		Tags:      nostr.Tags{},
	}

	if err := evt.Sign(sk); err != nil {
		t.Fatalf("Failed to sign event: %v", err)
	}

	return evt
}

// createAuthedContext creates a context with a mock authenticated WebSocket connection
func createAuthedContext(pubkey string) context.Context {
	ws := &khatru.WebSocket{
		AuthedPublicKey: pubkey,
	}
	return context.WithValue(context.Background(), wsKey, ws)
}

func TestKind513AuthenticationRequired(t *testing.T) {
	relay := createTestRelay(t)
	ctx := context.Background()

	// Test querying kind 513 without authentication
	filter := nostr.Filter{
		Kinds: []int{513},
		Limit: 10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "auth-required: kind 513 events require authentication" {
				t.Errorf("Expected auth-required message, got: %s", msg)
			}
			return // Test passed - filter was rejected
		}
	}

	t.Error("Expected filter to be rejected for unauthenticated kind 513 query")
}

func TestKind513WithAuthenticationButNoAuthorFilter(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create context with authenticated pubkey
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 with auth but no author filter
	filter := nostr.Filter{
		Kinds: []int{513},
		Limit: 10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "restricted: kind 513 events can only be queried by their author" {
				t.Errorf("Expected restricted message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected filter to be rejected when querying kind 513 without author filter")
}

func TestKind513WithWrongAuthor(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Create context with authenticated pubkey1
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 for a different author
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey2}, // Different author
		Limit:   10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "restricted: you can only query your own kind 513 events" {
				t.Errorf("Expected restricted message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected filter to be rejected when querying other user's kind 513 events")
}

func TestKind513WithCorrectAuthor(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create context with authenticated pubkey
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 for own events
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1}, // Same author
		Limit:   10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			t.Errorf("Expected filter to be accepted, but got rejected with: %s", msg)
			return
		}
	}

	// If we get here, all policies passed - success!
}

func TestKind513WithMultipleAuthorsIncludingSelf(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Create context with authenticated pubkey1
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 with multiple authors including self
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1, pubkey2}, // Multiple authors
		Limit:   10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "restricted: you can only query your own kind 513 events" {
				t.Errorf("Expected restricted message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected filter to be rejected when querying multiple authors for kind 513")
}

func TestOtherKindsNotAffected(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Test without authentication for non-513 kinds
	ctx := context.Background()

	filter := nostr.Filter{
		Kinds:   []int{1, 3, 1984}, // Other kinds
		Authors: []string{pubkey1, pubkey2},
		Limit:   10,
	}

	// Run the filter through kind 513 policy only
	// (other policies might reject it for different reasons)
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		// We only care about the kind 513 restriction here
		if reject && (msg == "auth-required: kind 513 events require authentication" ||
			msg == "restricted: kind 513 events can only be queried by their author" ||
			msg == "restricted: you can only query your own kind 513 events") {
			t.Errorf("Kind 513 policy should not affect other kinds, got: %s", msg)
			return
		}
	}

	// Success - kind 513 policy didn't interfere
}

func TestKind513MixedWithOtherKinds(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create context with authenticated pubkey
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 mixed with other kinds, correct author
	filter := nostr.Filter{
		Kinds:   []int{1, 513, 1984}, // Mixed kinds including 513
		Authors: []string{pubkey1},   // Correct author
		Limit:   10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			t.Errorf("Expected filter to be accepted for mixed kinds with correct author, got: %s", msg)
			return
		}
	}

	// Success - filter accepted
}

func TestKind513Integration(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create and store a kind 513 event
	evt := createSignedEvent(t, 513, "test private content", testPrivKey1)

	// Store the event
	ctx := context.Background()
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt); err != nil {
			t.Fatalf("Failed to store event: %v", err)
		}
	}

	// Try to query without auth - should be rejected by filter policy
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1},
		Limit:   10,
	}

	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "auth-required: kind 513 events require authentication" {
				t.Errorf("Expected auth-required message, got: %s", msg)
			}
			// Successfully rejected, continue test
			break
		}
	}

	// Now try with proper authentication
	authedCtx := createAuthedContext(pubkey1)

	// Query should pass all reject filters
	filterAllowed := false
	for _, rejectFn := range relay.RejectFilter {
		reject, _ := rejectFn(authedCtx, filter)
		if reject {
			t.Error("Expected authenticated query to be accepted")
			return
		}
	}

	// Now try to actually query events
	for _, queryFn := range relay.QueryEvents {
		ch, err := queryFn(authedCtx, filter)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		if ch != nil {
			filterAllowed = true
			// Collect events from channel
			events := []*nostr.Event{}
			for evt := range ch {
				events = append(events, evt)
			}

			// Should get exactly one event
			if len(events) != 1 {
				t.Errorf("Expected 1 event, got %d", len(events))
			}

			if len(events) > 0 && events[0].Kind != 513 {
				t.Errorf("Expected kind 513, got %d", events[0].Kind)
			}
		}
	}

	if !filterAllowed {
		t.Error("Query was not executed")
	}
}

func TestKind513ViaWebSocket(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create test events
	evt513_1 := createSignedEvent(t, 513, "private content 1", testPrivKey1)
	evt513_2 := createSignedEvent(t, 513, "private content 2", testPrivKey2)
	evt1_1 := createSignedEvent(t, 1, "public note", testPrivKey1)

	// Store events
	ctx := context.Background()
	for _, evt := range []*nostr.Event{evt513_1, evt513_2, evt1_1} {
		for _, storeFn := range relay.StoreEvent {
			if err := storeFn(ctx, evt); err != nil {
				t.Fatalf("Failed to store event: %v", err)
			}
		}
	}

	// Create test HTTP server
	server := httptest.NewServer(relay)
	defer server.Close()

	// Test 1: Unauthenticated request for kind 513 should fail filter policy
	reqMsg := []interface{}{
		"REQ",
		"sub1",
		map[string]interface{}{
			"kinds":   []int{513},
			"authors": []string{pubkey1},
		},
	}
	reqJSON, _ := json.Marshal(reqMsg)
	t.Logf("Test request (should be rejected): %s", reqJSON)

	// Test 2: Authenticated request for own kind 513 events should pass filter policy
	authedCtx := createAuthedContext(pubkey1)
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1},
	}

	rejected := false
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(authedCtx, filter)
		if reject {
			t.Errorf("Authenticated user should be able to query own kind 513 events, rejected with: %s", msg)
			rejected = true
		}
	}

	if !rejected {
		// Should be able to query
		for _, queryFn := range relay.QueryEvents {
			ch, err := queryFn(authedCtx, filter)
			if err != nil {
				t.Errorf("Query failed: %v", err)
			}
			if ch != nil {
				count := 0
				for evt := range ch {
					if evt.Kind == 513 && evt.PubKey == pubkey1 {
						count++
					}
				}
				if count != 1 {
					t.Errorf("Expected 1 kind 513 event from pubkey1, got %d", count)
				}
			}
		}
	}

	// Test 3: Kind 1 events should be queryable without auth
	filter2 := nostr.Filter{
		Kinds: []int{1},
	}

	for _, queryFn := range relay.QueryEvents {
		ch, err := queryFn(context.Background(), filter2)
		if err != nil {
			t.Errorf("Query for kind 1 should not fail: %v", err)
		}
		if ch != nil {
			count := 0
			for range ch {
				count++
			}
			if count < 1 {
				t.Errorf("Expected at least 1 kind 1 event, got %d", count)
			}
		}
	}
}

func TestKind513EmptyAuthorsListWithMixedKinds(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create context with authenticated pubkey
	ctx := createAuthedContext(pubkey1)

	// Test querying mixed kinds without author filter
	filter := nostr.Filter{
		Kinds: []int{1, 513}, // Includes 513
		Limit: 10,
		// No Authors specified
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "restricted: kind 513 events can only be queried by their author" {
				t.Errorf("Expected restricted message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected filter to be rejected when querying kind 513 without author filter")
}

func TestKind513WithDTagNoAuth(t *testing.T) {
	relay := createTestRelay(t)
	ctx := context.Background() // No authentication

	// Test querying kind 513 by #d tag without authentication - should be allowed
	filter := nostr.Filter{
		Kinds: []int{513},
		Tags:  nostr.TagMap{"d": []string{"some-identifier"}},
		Limit: 10,
	}

	// Run the filter through reject policies - should be allowed for invite links
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			t.Errorf("Expected filter with #d tag to be allowed without auth (for invite links), but got rejected with: %s", msg)
			return
		}
	}

	// Test passed - filter accepted
}

func TestKind513WithDTagAndAuth(t *testing.T) {
	relay := createTestRelay(t)

	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Create authenticated context for pubkey2 (NOT the author)
	ctx := createAuthedContext(pubkey2)

	// Test querying kind 513 by #d tag with auth but different author
	filter := nostr.Filter{
		Kinds: []int{513},
		Tags:  nostr.TagMap{"d": []string{"some-identifier"}},
		Limit: 10,
	}

	// Run the filter through reject policies - should pass with auth even if not the author
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			t.Errorf("Expected filter with #d tag and auth to be allowed, but got rejected with: %s", msg)
			return
		}
	}

	// Success - filter accepted
}

func TestKind513WithDTagAndAuthor(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create authenticated context
	ctx := createAuthedContext(pubkey1)

	// Test querying kind 513 by #d tag with authentication and matching author
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1},
		Tags:    nostr.TagMap{"d": []string{"some-identifier"}},
		Limit:   10,
	}

	// Run the filter through reject policies - should pass with auth
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			t.Errorf("Expected filter with #d tag and auth to be allowed, but got rejected with: %s", msg)
			return
		}
	}

	// Success - filter accepted
}

func TestKind513WithEmptyDTag(t *testing.T) {
	relay := createTestRelay(t)
	ctx := context.Background() // No authentication

	// Test querying kind 513 with empty #d tag array (should require auth)
	filter := nostr.Filter{
		Kinds: []int{513},
		Tags:  nostr.TagMap{"d": []string{}}, // Empty d tag
		Limit: 10,
	}

	// Run the filter through reject policies
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(ctx, filter)
		if reject {
			if msg != "auth-required: kind 513 events require authentication" {
				t.Errorf("Expected auth-required message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected filter with empty #d tag to require authentication")
}

func TestKind513WithDTagIntegration(t *testing.T) {
	relay := createTestRelay(t)

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create and store kind 513 events with #d tags
	evt1 := createSignedEvent(t, 513, "content with d tag", testPrivKey1)
	evt1.Tags = nostr.Tags{{"d", "test-identifier"}}
	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt1.Sign(sk)
		}
	}

	evt2 := createSignedEvent(t, 513, "content with different d tag", testPrivKey2)
	evt2.Tags = nostr.Tags{{"d", "another-identifier"}}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt2.Sign(sk)
		}
	}

	// Store events
	ctx := context.Background()
	for _, evt := range []*nostr.Event{evt1, evt2} {
		for _, storeFn := range relay.StoreEvent {
			if err := storeFn(ctx, evt); err != nil {
				t.Fatalf("Failed to store event: %v", err)
			}
		}
	}

	// Query by #d tag WITH auth - should work
	authedCtx := createAuthedContext(pubkey1)
	filter := nostr.Filter{
		Kinds:   []int{513},
		Authors: []string{pubkey1},
		Tags:    nostr.TagMap{"d": []string{"test-identifier"}},
	}

	// Verify filter is not rejected with auth
	for _, rejectFn := range relay.RejectFilter {
		reject, msg := rejectFn(authedCtx, filter)
		if reject {
			t.Errorf("Filter with #d tag and auth should be allowed, got rejected with: %s", msg)
			return
		}
	}

	// Query events
	for _, queryFn := range relay.QueryEvents {
		ch, err := queryFn(authedCtx, filter)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		if ch != nil {
			events := []*nostr.Event{}
			for evt := range ch {
				events = append(events, evt)
			}

			// Should get exactly one event
			if len(events) != 1 {
				t.Errorf("Expected 1 event with d=test-identifier, got %d", len(events))
			}

			if len(events) > 0 {
				if events[0].Kind != 513 {
					t.Errorf("Expected kind 513, got %d", events[0].Kind)
				}
				// Verify it has the correct #d tag
				foundDTag := false
				for _, tag := range events[0].Tags {
					if len(tag) >= 2 && tag[0] == "d" && tag[1] == "test-identifier" {
						foundDTag = true
						break
					}
				}
				if !foundDTag {
					t.Error("Event should have d=test-identifier tag")
				}
			}
		}
	}
}

// Kind 514 Tests

func TestKind514WithoutETag(t *testing.T) {
	relay, _ := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	// Create a kind 514 event without an 'e' tag (should be allowed even without whitelist)
	evt := createSignedEvent(t, 514, "invitation redemption", testPrivKey2)
	evt.Tags = nostr.Tags{{"p", getPubkeyFromPrivkey(testPrivKey1)}}

	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt.Sign(sk)
		}
	}

	// Run through reject policies
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt)
		if reject {
			if msg != "kind 514 must have an 'e' tag referencing a kind 513 invitation" {
				t.Errorf("Expected 'e' tag missing message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected kind 514 without 'e' tag to be rejected")
}

func TestKind514WithNonexistent513(t *testing.T) {
	relay, _ := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)

	// Create a kind 514 event with 'e' tag pointing to nonexistent event
	evt := createSignedEvent(t, 514, "invitation redemption", testPrivKey2)
	evt.Tags = nostr.Tags{
		{"e", "nonexistent1234567890abcdef1234567890abcdef1234567890abcdef123456"},
		{"p", pubkey1},
	}

	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt.Sign(sk)
		}
	}

	// Run through reject policies
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt)
		if reject {
			if msg != "referenced kind 513 invitation not found in relay" {
				t.Errorf("Expected 513 not found message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected kind 514 with nonexistent 513 reference to be rejected")
}

func TestKind514WithoutPTag(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Whitelist test pubkeys so they can create events
	whitelistMgr.AddToWhitelist(pubkey1)
	whitelistMgr.AddToWhitelist(pubkey2)

	// First create and store a kind 513 invitation
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{{"d", "test-invitation"}}

	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	// Store the 513 event
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513 event: %v", err)
		}
	}

	// Create a kind 514 event without p-tag
	evt514 := createSignedEvent(t, 514, "invitation redemption", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		// Missing p-tag
	}

	// Re-sign after adding tags
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	// Run through reject policies
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			if msg != "kind 514 must p-tag the author of the referenced kind 513 invitation" {
				t.Errorf("Expected p-tag missing message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected kind 514 without correct p-tag to be rejected")
}

func TestKind514WithWrongPTag(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)
	pubkey3 := getPubkeyFromPrivkey(testPrivKey3)

	// Whitelist test pubkeys so they can create events
	whitelistMgr.AddToWhitelist(pubkey1)
	whitelistMgr.AddToWhitelist(pubkey2)

	// First create and store a kind 513 invitation
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{{"d", "test-invitation"}}

	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	// Store the 513 event
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513 event: %v", err)
		}
	}

	// Create a kind 514 event with wrong p-tag (not the 513 author)
	evt514 := createSignedEvent(t, 514, "invitation redemption", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey3}, // Wrong pubkey - should be pubkey1
	}

	// Re-sign after adding tags
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	// Run through reject policies
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			if msg != "kind 514 must p-tag the author of the referenced kind 513 invitation" {
				t.Errorf("Expected p-tag mismatch message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected kind 514 with wrong p-tag to be rejected")
}

func TestKind514ValidInvitationRedemption(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Whitelist pubkey1 so it can create the invitation
	whitelistMgr.AddToWhitelist(pubkey1)

	// Verify pubkey2 is not initially whitelisted
	if whitelistMgr.IsWhitelisted(pubkey2) {
		t.Error("pubkey2 should not be whitelisted initially")
	}

	// First create and store a kind 513 invitation
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{{"d", "test-invitation"}}

	// Re-sign after adding tags
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	// Store the 513 event
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513 event: %v", err)
		}
	}

	// Create a valid kind 514 event
	evt514 := createSignedEvent(t, 514, "invitation redemption", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1}, // Correct p-tag
	}

	// Re-sign after adding tags
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	// Run through reject policies - should NOT be rejected
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			t.Errorf("Valid kind 514 should not be rejected, but got: %s", msg)
			return
		}
	}

	// Store the 514 event - this should trigger whitelisting
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514); err != nil {
			t.Fatalf("Failed to store kind 514 event: %v", err)
		}
	}

	// Verify pubkey2 is now whitelisted
	if !whitelistMgr.IsWhitelisted(pubkey2) {
		t.Error("pubkey2 should be whitelisted after kind 514 submission")
	}
}

func TestKind514IntegrationWithMultipleInvitations(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)

	// Whitelist pubkeys so they can create events
	whitelistMgr.AddToWhitelist(pubkey1)
	whitelistMgr.AddToWhitelist(pubkey2)
	whitelistMgr.AddToWhitelist(getPubkeyFromPrivkey(testPrivKey3))

	// Create two different kind 513 invitations from different authors
	evt513_1 := createSignedEvent(t, 513, "invitation 1", testPrivKey1)
	evt513_1.Tags = nostr.Tags{{"d", "invitation-1"}}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513_1.Sign(sk)
		}
	}

	evt513_2 := createSignedEvent(t, 513, "invitation 2", testPrivKey3)
	evt513_2.Tags = nostr.Tags{{"d", "invitation-2"}}
	prefix, data, _ = nip19.Decode(testPrivKey3)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513_2.Sign(sk)
		}
	}

	// Store both 513 events
	for _, evt := range []*nostr.Event{evt513_1, evt513_2} {
		for _, storeFn := range relay.StoreEvent {
			if err := storeFn(ctx, evt); err != nil {
				t.Fatalf("Failed to store kind 513 event: %v", err)
			}
		}
	}

	// pubkey2 redeems invitation 1
	evt514_1 := createSignedEvent(t, 514, "redeeming invitation 1", testPrivKey2)
	evt514_1.Tags = nostr.Tags{
		{"e", evt513_1.ID},
		{"p", pubkey1},
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_1.Sign(sk)
		}
	}

	// Verify it passes validation
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514_1)
		if reject {
			t.Errorf("Valid kind 514 for invitation 1 should not be rejected: %s", msg)
			return
		}
	}

	// Store it
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514_1); err != nil {
			t.Fatalf("Failed to store kind 514 event: %v", err)
		}
	}

	// Verify pubkey2 is whitelisted
	if !whitelistMgr.IsWhitelisted(pubkey2) {
		t.Error("pubkey2 should be whitelisted after redeeming invitation 1")
	}

	// Now test that a 514 referencing invitation 2 but p-tagging the wrong author fails
	evt514_bad := createSignedEvent(t, 514, "bad redemption", testPrivKey2)
	evt514_bad.Tags = nostr.Tags{
		{"e", evt513_2.ID},
		{"p", pubkey1}, // Wrong - should be pubkey3
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_bad.Sign(sk)
		}
	}

	// This should be rejected
	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514_bad)
		if reject {
			if msg != "kind 514 must p-tag the author of the referenced kind 513 invitation" {
				t.Errorf("Expected p-tag mismatch message, got: %s", msg)
			}
			return // Test passed
		}
	}

	t.Error("Expected kind 514 with wrong p-tag for invitation 2 to be rejected")
}

// Code Validation Tests

func TestKind514WithoutCodeTag(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	whitelistMgr.AddToWhitelist(pubkey1)

	// Create 513 invitation with code tags
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{
		{"d", "test-inv"},
		{"code", "abc123xyz456abc123xyz456"},
	}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513: %v", err)
		}
	}

	// Create 514 without code tag
	evt514 := createSignedEvent(t, 514, "redeem", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			if msg != "kind 514 must have a 'code' tag" {
				t.Errorf("Expected code tag missing message, got: %s", msg)
			}
			return
		}
	}

	t.Error("Expected kind 514 without code tag to be rejected")
}

func TestKind514WithInvalidCode(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	whitelistMgr.AddToWhitelist(pubkey1)

	// Create 513 invitation with specific codes
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{
		{"d", "test-inv"},
		{"code", "validcode123validcode123"},
		{"code", "anothercode456anothercode"},
	}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513: %v", err)
		}
	}

	// Create 514 with invalid code
	evt514 := createSignedEvent(t, 514, "redeem", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "invalidcode789invalidcode"}, // Not in 513
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			if msg != "invalid code: code not found in referenced kind 513 invitation" {
				t.Errorf("Expected invalid code message, got: %s", msg)
			}
			return
		}
	}

	t.Error("Expected kind 514 with invalid code to be rejected")
}

func TestKind514WithValidCode(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)
	whitelistMgr.AddToWhitelist(pubkey1)

	// Create 513 invitation with code tags
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{
		{"d", "test-inv"},
		{"code", "validcode123validcode123"},
		{"code", "anothercode456anothercode"},
	}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513: %v", err)
		}
	}

	// Create 514 with valid code
	evt514 := createSignedEvent(t, 514, "redeem", testPrivKey2)
	evt514.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "validcode123validcode123"},
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514.Sign(sk)
		}
	}

	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514)
		if reject {
			t.Errorf("Valid kind 514 with valid code should not be rejected, got: %s", msg)
			return
		}
	}

	// Store it
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514); err != nil {
			t.Fatalf("Failed to store kind 514: %v", err)
		}
	}

	// Verify pubkey2 is whitelisted
	if !whitelistMgr.IsWhitelisted(pubkey2) {
		t.Error("pubkey2 should be whitelisted after valid 514 submission")
	}
}

func TestKind514WithUsedCode(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	whitelistMgr.AddToWhitelist(pubkey1)

	// Create 513 invitation with code tags
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{
		{"d", "test-inv"},
		{"code", "code1code1code1code1code1"},
		{"code", "code2code2code2code2code2"},
	}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513: %v", err)
		}
	}

	// First user redeems with code1
	evt514_1 := createSignedEvent(t, 514, "redeem", testPrivKey2)
	evt514_1.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "code1code1code1code1code1"},
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_1.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514_1); err != nil {
			t.Fatalf("Failed to store first kind 514: %v", err)
		}
	}

	// Second user tries to use the same code
	evt514_2 := createSignedEvent(t, 514, "redeem", testPrivKey3)
	evt514_2.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "code1code1code1code1code1"}, // Same code
	}
	prefix, data, _ = nip19.Decode(testPrivKey3)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_2.Sign(sk)
		}
	}

	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514_2)
		if reject {
			if msg != "code already used: this invitation code has been redeemed" {
				t.Errorf("Expected code already used message, got: %s", msg)
			}
			return
		}
	}

	t.Error("Expected kind 514 with used code to be rejected")
}

func TestKind514MultipleCodesAvailable(t *testing.T) {
	relay, whitelistMgr := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	pubkey1 := getPubkeyFromPrivkey(testPrivKey1)
	pubkey2 := getPubkeyFromPrivkey(testPrivKey2)
	pubkey3 := getPubkeyFromPrivkey(testPrivKey3)
	whitelistMgr.AddToWhitelist(pubkey1)

	// Create 513 invitation with multiple codes
	evt513 := createSignedEvent(t, 513, "invitation", testPrivKey1)
	evt513.Tags = nostr.Tags{
		{"d", "test-inv"},
		{"code", "code1code1code1code1code1"},
		{"code", "code2code2code2code2code2"},
		{"code", "code3code3code3code3code3"},
	}
	prefix, data, _ := nip19.Decode(testPrivKey1)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt513.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt513); err != nil {
			t.Fatalf("Failed to store kind 513: %v", err)
		}
	}

	// User 1 redeems with code1
	evt514_1 := createSignedEvent(t, 514, "redeem1", testPrivKey2)
	evt514_1.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "code1code1code1code1code1"},
	}
	prefix, data, _ = nip19.Decode(testPrivKey2)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_1.Sign(sk)
		}
	}

	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514_1); err != nil {
			t.Fatalf("Failed to store first 514: %v", err)
		}
	}

	// User 2 can still redeem with code2
	evt514_2 := createSignedEvent(t, 514, "redeem2", testPrivKey3)
	evt514_2.Tags = nostr.Tags{
		{"e", evt513.ID},
		{"p", pubkey1},
		{"code", "code2code2code2code2code2"},
	}
	prefix, data, _ = nip19.Decode(testPrivKey3)
	if prefix == "nsec" {
		if sk, ok := data.(string); ok {
			evt514_2.Sign(sk)
		}
	}

	for _, rejectFn := range relay.RejectEvent {
		reject, msg := rejectFn(ctx, evt514_2)
		if reject {
			t.Errorf("Valid 514 with unused code should not be rejected, got: %s", msg)
			return
		}
	}

	// Should be able to store it
	for _, storeFn := range relay.StoreEvent {
		if err := storeFn(ctx, evt514_2); err != nil {
			t.Fatalf("Failed to store second 514: %v", err)
		}
	}

	// Both users should be whitelisted
	if !whitelistMgr.IsWhitelisted(pubkey2) || !whitelistMgr.IsWhitelisted(pubkey3) {
		t.Error("Both users should be whitelisted after valid redemptions")
	}
}
