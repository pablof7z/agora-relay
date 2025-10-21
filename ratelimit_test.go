package main

import (
	"context"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// TestRateLimitTier0 tests rate limiting for tier 0 users (0-4 followers)
func TestRateLimitTier0(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "testpubkey123"

	// Tier 0 user should have limit of 30 kind:1 per hour
	for i := 0; i < 30; i++ {
		allowed, _ := wm.CheckRateLimit(pubkey, 1)
		if !allowed {
			t.Fatalf("Request %d should be allowed but was rejected", i+1)
		}
	}

	// 31st request should be rejected
	allowed, msg := wm.CheckRateLimit(pubkey, 1)
	if allowed {
		t.Error("31st request should be rejected for tier 0 user")
	}
	if msg == "" {
		t.Error("Expected rate limit message")
	}
}

// TestRateLimitTier1 tests rate limiting for tier 1 users (5+ followers)
func TestRateLimitTier1(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "testpubkey456"

	// Give user 5 followers to reach tier 1
	for i := 0; i < 5; i++ {
		wm.IncrementFollowerCount(pubkey)
	}

	tier := wm.GetTier(pubkey)
	if tier != 1 {
		t.Fatalf("Expected tier 1, got tier %d", tier)
	}

	// Tier 1 user should have limit of 100 kind:1 per hour
	for i := 0; i < 100; i++ {
		allowed, _ := wm.CheckRateLimit(pubkey, 1)
		if !allowed {
			t.Fatalf("Request %d should be allowed for tier 1 user but was rejected", i+1)
		}
	}

	// 101st request should be rejected
	allowed, msg := wm.CheckRateLimit(pubkey, 1)
	if allowed {
		t.Error("101st request should be rejected even for tier 1 user")
	}
	if msg == "" {
		t.Error("Expected rate limit message")
	}
}

// TestRateLimitWhitelisted tests that whitelisted users bypass rate limits
func TestRateLimitWhitelisted(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "whitelistedpubkey"
	wm.AddToWhitelist(pubkey)

	// Whitelisted users should be able to post unlimited events
	for i := 0; i < 200; i++ {
		allowed, msg := wm.CheckRateLimit(pubkey, 1)
		if !allowed {
			t.Fatalf("Whitelisted user should bypass rate limits but got rejected at %d: %s", i+1, msg)
		}
	}
}

// TestContentSpamURLFilter tests URL filtering for non-whitelisted users
func TestContentSpamURLFilter(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "nonwhitelisted"

	tests := []struct {
		content  string
		allowed  bool
		desc     string
	}{
		{"Hello world", true, "plain text"},
		{"Check out http://example.com", false, "http URL"},
		{"Visit https://nostr.com", false, "https URL"},
		{"See www.example.com for more", false, "www URL"},
		{"HTTP://EXAMPLE.COM in caps", false, "uppercase URL"},
		{"email@example.com is fine", true, "email not blocked"},
		{"No links here!", true, "no URL"},
	}

	for _, tt := range tests {
		allowed, _ := wm.CheckContentSpam(pubkey, tt.content)
		if allowed != tt.allowed {
			t.Errorf("Content '%s' (%s): expected allowed=%v, got %v", tt.content, tt.desc, tt.allowed, allowed)
		}
	}
}

// TestContentSpamDuplicateDetection tests duplicate content filtering
func TestContentSpamDuplicateDetection(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "spammer"
	content := "This is my original note"

	// First post should be allowed
	allowed, _ := wm.CheckContentSpam(pubkey, content)
	if !allowed {
		t.Error("First post should be allowed")
	}

	// Immediate duplicate should be rejected
	allowed, msg := wm.CheckContentSpam(pubkey, content)
	if allowed {
		t.Error("Duplicate content should be rejected")
	}
	if msg != "duplicate content posted too recently" {
		t.Errorf("Expected duplicate message, got: %s", msg)
	}

	// Slightly different content should be allowed
	allowed, _ = wm.CheckContentSpam(pubkey, "This is a different note")
	if !allowed {
		t.Error("Different content should be allowed")
	}
}

// TestContentSpamWhitelistedBypass tests that whitelisted users bypass content filters
func TestContentSpamWhitelistedBypass(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "trusted"
	wm.AddToWhitelist(pubkey)

	// Whitelisted user can post URLs
	allowed, _ := wm.CheckContentSpam(pubkey, "Check out https://example.com")
	if !allowed {
		t.Error("Whitelisted users should be able to post URLs")
	}

	// Whitelisted user can post duplicates
	content := "Same content"
	wm.CheckContentSpam(pubkey, content)
	allowed, _ = wm.CheckContentSpam(pubkey, content)
	if !allowed {
		t.Error("Whitelisted users should be able to post duplicate content")
	}
}

// TestTierProgression tests that users progress through tiers based on followers
func TestTierProgression(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	pubkey := "newuser"

	// Start at tier 0
	tier := wm.GetTier(pubkey)
	if tier != 0 {
		t.Errorf("New user should be tier 0, got %d", tier)
	}

	// Add 3 followers - still tier 0
	for i := 0; i < 3; i++ {
		wm.IncrementFollowerCount(pubkey)
	}
	tier = wm.GetTier(pubkey)
	if tier != 0 {
		t.Errorf("User with 3 followers should be tier 0, got %d", tier)
	}

	// Add 2 more followers to reach 5 - should be tier 1
	for i := 0; i < 2; i++ {
		wm.IncrementFollowerCount(pubkey)
	}
	tier = wm.GetTier(pubkey)
	if tier != 1 {
		t.Errorf("User with 5 followers should be tier 1, got %d", tier)
	}

	// Whitelisting should make them tier 2
	wm.AddToWhitelist(pubkey)
	tier = wm.GetTier(pubkey)
	if tier != 2 {
		t.Errorf("Whitelisted user should be tier 2, got %d", tier)
	}
}

// TestReportingTier0 tests instant ban for tier 0 users
func TestReportingTier0(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	reporter := "whitelistedreporter"
	reported := "tier0spammer"

	wm.AddToWhitelist(reporter)

	// Single report should ban tier 0 user
	shouldBan := wm.HandleReportNonWhitelisted(reporter, reported)
	if !shouldBan {
		t.Error("Single report should ban tier 0 user")
	}
}

// TestReportingTier1 tests that tier 1 users require 3 reports
func TestReportingTier1(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	reporter1 := "reporter1"
	reporter2 := "reporter2"
	reporter3 := "reporter3"
	reported := "tier1user"

	// Whitelist reporters
	wm.AddToWhitelist(reporter1)
	wm.AddToWhitelist(reporter2)
	wm.AddToWhitelist(reporter3)

	// Make reported user tier 1
	for i := 0; i < 5; i++ {
		wm.IncrementFollowerCount(reported)
	}

	// First report should not ban
	shouldBan := wm.HandleReportNonWhitelisted(reporter1, reported)
	if shouldBan {
		t.Error("First report should not ban tier 1 user")
	}

	// Second report should not ban
	shouldBan = wm.HandleReportNonWhitelisted(reporter2, reported)
	if shouldBan {
		t.Error("Second report should not ban tier 1 user")
	}

	// Third report should ban
	shouldBan = wm.HandleReportNonWhitelisted(reporter3, reported)
	if !shouldBan {
		t.Error("Third report should ban tier 1 user")
	}
}

// TestReportingNonWhitelistedReporter tests that non-whitelisted users can't report
func TestReportingNonWhitelistedReporter(t *testing.T) {
	config := &Config{
		Policies: PoliciesConfig{
			TrustedPubkeys: []string{},
		},
	}
	wm := NewWhitelistManager(config)

	reporter := "nonwhitelisted"
	reported := "someguy"

	// Non-whitelisted reporter should not be able to ban
	shouldBan := wm.HandleReportNonWhitelisted(reporter, reported)
	if shouldBan {
		t.Error("Non-whitelisted user should not be able to report/ban")
	}
}

// TestShadowBanTier0Integration tests shadow ban filtering in a relay context
func TestShadowBanTier0Integration(t *testing.T) {
	relay, wm := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	tier0User := "aa" + generateTestPubkey()
	whitelistedUser := "bb" + generateTestPubkey()

	// Whitelist one user
	wm.AddToWhitelist(whitelistedUser)

	// Create kind 1 events from both users
	tier0Event := &nostr.Event{
		Kind:      1,
		Content:   "Message from tier 0 user",
		CreatedAt: nostr.Now(),
		PubKey:    tier0User,
		Tags:      nostr.Tags{},
	}
	tier0Event.ID = tier0Event.GetID()

	whitelistedEvent := &nostr.Event{
		Kind:      1,
		Content:   "Message from whitelisted user",
		CreatedAt: nostr.Now(),
		PubKey:    whitelistedUser,
		Tags:      nostr.Tags{},
	}
	whitelistedEvent.ID = whitelistedEvent.GetID()

	// Store both events
	for _, storeFn := range relay.StoreEvent {
		storeFn(ctx, tier0Event)
		storeFn(ctx, whitelistedEvent)
	}

	// Query without explicit authors - should only return whitelisted event
	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Kinds: []int{1},
			Limit: 100,
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		found := map[string]bool{}
		for event := range ch {
			found[event.PubKey] = true
		}

		if found[tier0User] {
			t.Error("Tier 0 user's event should be shadow banned in general query")
		}
		if !found[whitelistedUser] {
			t.Error("Whitelisted user's event should be visible")
		}

		break
	}

	// Query with explicit author - tier 0 event should be visible
	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Kinds:   []int{1},
			Authors: []string{tier0User},
			Limit:   100,
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			t.Fatalf("Query with author failed: %v", err)
		}

		foundTier0 := false
		for event := range ch {
			if event.PubKey == tier0User {
				foundTier0 = true
			}
		}

		if !foundTier0 {
			t.Error("Tier 0 user's event should be visible when explicitly queried")
		}

		break
	}
}

func generateTestPubkey() string {
	return time.Now().Format("20060102150405")
}

// TestShadowBanRemovedWith1Follower tests that shadow ban is removed with 1 follower
func TestShadowBanRemovedWith1Follower(t *testing.T) {
	relay, wm := createTestRelayWithWhitelistAccess(t)
	ctx := context.Background()

	nonWhitelistedUser := "cc" + generateTestPubkey()
	whitelistedUser := "dd" + generateTestPubkey()

	// Whitelist one user
	wm.AddToWhitelist(whitelistedUser)

	// Create kind 1 event from non-whitelisted user
	event := &nostr.Event{
		Kind:      1,
		Content:   "Message from user with 0 followers",
		CreatedAt: nostr.Now(),
		PubKey:    nonWhitelistedUser,
		Tags:      nostr.Tags{},
	}
	event.ID = event.GetID()

	// Store event
	for _, storeFn := range relay.StoreEvent {
		storeFn(ctx, event)
		break
	}

	// Query without explicit authors - should NOT find the event (shadow banned)
	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Kinds: []int{1},
			Limit: 100,
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		foundBefore := false
		for evt := range ch {
			if evt.PubKey == nonWhitelistedUser {
				foundBefore = true
			}
		}

		if foundBefore {
			t.Error("User with 0 followers should be shadow banned")
		}

		break
	}

	// Now give them 1 follower
	wm.IncrementFollowerCount(nonWhitelistedUser)

	// Query again - should NOW find the event (not shadow banned anymore)
	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Kinds: []int{1},
			Limit: 100,
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		foundAfter := false
		for evt := range ch {
			if evt.PubKey == nonWhitelistedUser {
				foundAfter = true
			}
		}

		if !foundAfter {
			t.Error("User with 1+ followers should NOT be shadow banned")
		}

		break
	}
}
