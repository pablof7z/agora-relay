package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/puzpuzpuz/xsync/v3"
)

type WhitelistManager struct {
	config *Config

	// Thread-safe maps
	whitelist          *xsync.MapOf[string, bool]  // pubkey -> whitelisted
	dynamicWhitelist   *xsync.MapOf[string, bool]  // pubkeys added via 514/p-tags (preserved across syncs)
	bannedList         *xsync.MapOf[string, bool]  // pubkey -> banned
	reportCounts       *xsync.MapOf[string, int]   // pubkey -> report count from whitelisted users
	invitationCounts   *xsync.MapOf[string, int]   // pubkey -> successful invitation count
	followerCounts     *xsync.MapOf[string, int]   // pubkey -> count of whitelisted followers (for tiering)
	trustedPubkeys     map[string]bool             // set of trusted pubkeys

	// Rate limiting for non-whitelisted users
	rateLimitWindows   *xsync.MapOf[string, *RateLimitWindow]
	recentContent      *RecentContent

	mu                 sync.RWMutex
	lastSyncTime       time.Time
	syncInProgress     bool
}

// RateLimitWindow tracks event counts per kind within a time window
type RateLimitWindow struct {
	mu         sync.Mutex
	events     map[int][]time.Time // kind -> timestamps
	lastClean  time.Time
}

// RecentContent tracks recent content hashes for duplicate detection
type RecentContent struct {
	mu      sync.RWMutex
	hashes  map[string]time.Time // content hash -> timestamp
}

func NewWhitelistManager(config *Config) *WhitelistManager {
	wm := &WhitelistManager{
		config:           config,
		whitelist:        xsync.NewMapOf[string, bool](),
		dynamicWhitelist: xsync.NewMapOf[string, bool](),
		bannedList:       xsync.NewMapOf[string, bool](),
		reportCounts:     xsync.NewMapOf[string, int](),
		invitationCounts: xsync.NewMapOf[string, int](),
		followerCounts:   xsync.NewMapOf[string, int](),
		rateLimitWindows: xsync.NewMapOf[string, *RateLimitWindow](),
		trustedPubkeys:   make(map[string]bool),
		recentContent: &RecentContent{
			hashes: make(map[string]time.Time),
		},
	}

	// Build trusted pubkeys set
	for _, pubkey := range config.Policies.TrustedPubkeys {
		wm.trustedPubkeys[pubkey] = true
	}

	// Start background cleanup for rate limit windows and recent content
	go wm.cleanupLoop()

	return wm
}

func (wm *WhitelistManager) IsWhitelisted(pubkey string) bool {
	// Check if banned first
	if banned, exists := wm.bannedList.Load(pubkey); exists && banned {
		return false
	}

	// Check if in dynamic whitelist (kind 514 or p-tags)
	if whitelisted, exists := wm.dynamicWhitelist.Load(pubkey); exists && whitelisted {
		return true
	}

	// Check if in regular whitelist (from follow intersection)
	whitelisted, exists := wm.whitelist.Load(pubkey)
	return exists && whitelisted
}

func (wm *WhitelistManager) IsTrusted(pubkey string) bool {
	return wm.trustedPubkeys[pubkey]
}

func (wm *WhitelistManager) IsBanned(pubkey string) bool {
	banned, exists := wm.bannedList.Load(pubkey)
	return exists && banned
}

func (wm *WhitelistManager) AddToWhitelist(pubkey string) {
	if !wm.IsBanned(pubkey) {
		wm.dynamicWhitelist.Store(pubkey, true)
		log.Printf("Added pubkey to dynamic whitelist: %s", pubkey)
	}
}

func (wm *WhitelistManager) BanPubkey(pubkey string, reason string) {
	wm.bannedList.Store(pubkey, true)
	wm.whitelist.Delete(pubkey)        // Remove from whitelist if present
	wm.dynamicWhitelist.Delete(pubkey) // Remove from dynamic whitelist if present
	log.Printf("Banned pubkey %s: %s", pubkey, reason)
}

func (wm *WhitelistManager) HandleReport(reporterPubkey string, reportedPubkey string) {
	// If reporter is a trusted pubkey, immediately ban
	if wm.IsTrusted(reporterPubkey) {
		wm.BanPubkey(reportedPubkey, "reported by trusted pubkey")
		return
	}

	// If reporter is whitelisted, increment report count
	if wm.IsWhitelisted(reporterPubkey) {
		currentCount, _ := wm.reportCounts.Load(reportedPubkey)
		newCount := currentCount + 1
		wm.reportCounts.Store(reportedPubkey, newCount)
		
		log.Printf("Report count for %s: %d/%d", reportedPubkey, newCount, wm.config.Policies.ReportThreshold)
		
		// Check if threshold reached
		if newCount >= wm.config.Policies.ReportThreshold {
			wm.BanPubkey(reportedPubkey, fmt.Sprintf("reached report threshold (%d reports)", newCount))
			wm.reportCounts.Delete(reportedPubkey) // Clean up
		}
	}
}

func (wm *WhitelistManager) SyncWhitelist(ctx context.Context) error {
	wm.mu.Lock()
	if wm.syncInProgress {
		wm.mu.Unlock()
		return fmt.Errorf("sync already in progress")
	}
	wm.syncInProgress = true
	wm.mu.Unlock()

	defer func() {
		wm.mu.Lock()
		wm.syncInProgress = false
		wm.lastSyncTime = time.Now()
		wm.mu.Unlock()
	}()

	log.Printf("Starting whitelist sync from trusted pubkeys")

	// Fetch kind:3 events from all trusted pubkeys
	followLists := make(map[string][]string) // trusted_pubkey -> follows
	
	for _, trustedPubkey := range wm.config.Policies.TrustedPubkeys {
		follows, err := wm.fetchFollowList(ctx, trustedPubkey)
		if err != nil {
			log.Printf("Failed to fetch follow list for %s: %v", trustedPubkey, err)
			continue
		}
		followLists[trustedPubkey] = follows
		log.Printf("Fetched %d follows for trusted pubkey %s", len(follows), trustedPubkey)
	}

	// Find intersection of all follow lists
	intersection := wm.findFollowsIntersection(followLists)
	log.Printf("Found %d pubkeys followed by all trusted pubkeys", len(intersection))

	// Update whitelist with intersection
	newWhitelist := xsync.NewMapOf[string, bool]()
	for pubkey := range intersection {
		if !wm.IsBanned(pubkey) {
			newWhitelist.Store(pubkey, true)
		}
	}

	// Replace the whitelist
	wm.whitelist = newWhitelist
	
	log.Printf("Whitelist sync completed, %d pubkeys whitelisted", len(intersection))
	return nil
}

func (wm *WhitelistManager) fetchFollowList(ctx context.Context, pubkey string) ([]string, error) {
	// Connect to bootstrap relays to fetch kind:3 events
	for _, relayURL := range wm.config.Policies.BootstrapRelays {
		follows, err := wm.fetchFromRelay(ctx, relayURL, pubkey)
		if err != nil {
			log.Printf("Failed to fetch from relay %s: %v", relayURL, err)
			continue
		}
		if len(follows) > 0 {
			return follows, nil
		}
	}
	
	return nil, fmt.Errorf("no follow list found for pubkey %s", pubkey)
}

func (wm *WhitelistManager) fetchFromRelay(ctx context.Context, relayURL, pubkey string) ([]string, error) {
	relay, err := nostr.RelayConnect(ctx, relayURL)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to relay %s: %w", relayURL, err)
	}
	defer relay.Close()

	// Create filter for kind:3 (contact list) events
	filter := nostr.Filter{
		Authors: []string{pubkey},
		Kinds:   []int{3},
		Limit:   1,
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	events, err := relay.QuerySync(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to query relay: %w", err)
	}

	if len(events) == 0 {
		return []string{}, nil
	}

	// Get the most recent kind:3 event
	latestEvent := events[0]
	for _, event := range events {
		if event.CreatedAt > latestEvent.CreatedAt {
			latestEvent = event
		}
	}

	// Extract follows from p-tags
	var follows []string
	for _, tag := range latestEvent.Tags {
		if len(tag) >= 2 && tag[0] == "p" {
			// Validate the pubkey
			if len(tag[1]) == 64 { // hex pubkey length
				follows = append(follows, tag[1])
			} else {
				// Try to decode if it's in npub format
				if prefix, data, err := nip19.Decode(tag[1]); err == nil && prefix == "npub" {
					if pubkey, ok := data.(string); ok {
						follows = append(follows, pubkey)
					}
				}
			}
		}
	}

	// Limit the number of follows to prevent abuse
	if len(follows) > wm.config.Policies.MaxFollowListSize {
		log.Printf("Follow list for %s exceeds max size (%d), truncating to %d", 
			pubkey, len(follows), wm.config.Policies.MaxFollowListSize)
		follows = follows[:wm.config.Policies.MaxFollowListSize]
	}

	return follows, nil
}

func (wm *WhitelistManager) findFollowsIntersection(followLists map[string][]string) map[string]bool {
	if len(followLists) == 0 {
		return make(map[string]bool)
	}

	// Count occurrences of each pubkey
	pubkeyCounts := make(map[string]int)
	for _, follows := range followLists {
		for _, pubkey := range follows {
			pubkeyCounts[pubkey]++
		}
	}

	// Find pubkeys that appear in all follow lists
	requiredCount := len(followLists)
	intersection := make(map[string]bool)
	for pubkey, count := range pubkeyCounts {
		if count == requiredCount {
			intersection[pubkey] = true
		}
	}

	return intersection
}

func (wm *WhitelistManager) StartPeriodicSync(ctx context.Context) {
	syncInterval, err := time.ParseDuration(wm.config.Policies.SyncInterval)
	if err != nil {
		log.Printf("Invalid sync interval, defaulting to 1 hour: %v", err)
		syncInterval = time.Hour
	}

	// Initial sync
	if err := wm.SyncWhitelist(ctx); err != nil {
		log.Printf("Initial whitelist sync failed: %v", err)
	}

	// Periodic sync
	ticker := time.NewTicker(syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("Stopping periodic whitelist sync")
			return
		case <-ticker.C:
			if err := wm.SyncWhitelist(ctx); err != nil {
				log.Printf("Periodic whitelist sync failed: %v", err)
			}
		}
	}
}

func (wm *WhitelistManager) GetStats() map[string]interface{} {
	wm.mu.RLock()
	defer wm.mu.RUnlock()

	whitelistCount := 0
	wm.whitelist.Range(func(key string, value bool) bool {
		if value {
			whitelistCount++
		}
		return true
	})

	dynamicWhitelistCount := 0
	wm.dynamicWhitelist.Range(func(key string, value bool) bool {
		if value {
			dynamicWhitelistCount++
		}
		return true
	})

	bannedCount := 0
	wm.bannedList.Range(func(key string, value bool) bool {
		if value {
			bannedCount++
		}
		return true
	})

	return map[string]interface{}{
		"whitelisted_count":         whitelistCount,
		"dynamic_whitelisted_count": dynamicWhitelistCount,
		"banned_count":              bannedCount,
		"trusted_count":             len(wm.trustedPubkeys),
		"last_sync":                 wm.lastSyncTime,
		"sync_in_progress":          wm.syncInProgress,
	}
}

// GetWhitelistedPubkeys returns a list of all whitelisted pubkeys
func (wm *WhitelistManager) GetWhitelistedPubkeys() []string {
	var pubkeys []string
	wm.whitelist.Range(func(key string, value bool) bool {
		if value {
			pubkeys = append(pubkeys, key)
		}
		return true
	})
	return pubkeys
}

// GetBannedList returns a list of all banned pubkeys
func (wm *WhitelistManager) GetBannedList() []string {
	var pubkeys []string
	wm.bannedList.Range(func(key string, value bool) bool {
		if value {
			pubkeys = append(pubkeys, key)
		}
		return true
	})
	return pubkeys
}

// Ban is a simplified version of BanPubkey for NIP-86
func (wm *WhitelistManager) Ban(pubkey string) {
	wm.BanPubkey(pubkey, "banned via NIP-86")
}

// RecordInvitation increments the invitation count for a pubkey
func (wm *WhitelistManager) RecordInvitation(inviterPubkey string) {
	currentCount, _ := wm.invitationCounts.Load(inviterPubkey)
	wm.invitationCounts.Store(inviterPubkey, currentCount+1)
	log.Printf("Recorded invitation for %s, total: %d", inviterPubkey, currentCount+1)
}

// LoadExistingInvitations loads existing kind 514 events and counts them
func (wm *WhitelistManager) LoadExistingInvitations(ctx context.Context, queryFunctions []func(context.Context, nostr.Filter) (chan *nostr.Event, error)) {
	log.Println("Loading existing kind 514 invitation events...")

	for _, queryFn := range queryFunctions {
		filter := nostr.Filter{
			Kinds: []int{514},
			Limit: 10000, // Load up to 10k invitations
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			log.Printf("Failed to query kind 514 events: %v", err)
			continue
		}

		if ch == nil {
			continue
		}

		count := 0
		inviterCounts := make(map[string]int)

		for event := range ch {
			// Extract the inviter's pubkey from the p-tag
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "p" {
					inviterPubkey := tag[1]
					inviterCounts[inviterPubkey]++
					count++
					break
				}
			}
		}

		// Store the counts
		for pubkey, invCount := range inviterCounts {
			wm.invitationCounts.Store(pubkey, invCount)
			log.Printf("Loaded %d invitations for %s", invCount, pubkey)
		}

		log.Printf("Loaded %d total existing kind 514 invitations from %d inviters", count, len(inviterCounts))
		break
	}
}

// LeaderboardEntry represents a single entry in the invitation leaderboard
type LeaderboardEntry struct {
	Pubkey         string
	InvitationCount int
	ShortPubkey    string
}

// GetInvitationLeaderboard returns the top N inviters sorted by invitation count
func (wm *WhitelistManager) GetInvitationLeaderboard(limit int) []LeaderboardEntry {
	var entries []LeaderboardEntry

	wm.invitationCounts.Range(func(pubkey string, count int) bool {
		shortPubkey := pubkey
		if len(pubkey) > 16 {
			shortPubkey = pubkey[:8] + "..." + pubkey[len(pubkey)-8:]
		}

		entries = append(entries, LeaderboardEntry{
			Pubkey:         pubkey,
			InvitationCount: count,
			ShortPubkey:    shortPubkey,
		})
		return true
	})

	// Sort by invitation count (descending)
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			if entries[j].InvitationCount > entries[i].InvitationCount {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
	}

	// Limit the results
	if len(entries) > limit {
		entries = entries[:limit]
	}

	return entries
}
// GetFollowerCount returns the number of whitelisted users following a pubkey
func (wm *WhitelistManager) GetFollowerCount(pubkey string) int {
	count, _ := wm.followerCounts.Load(pubkey)
	return count
}

// IncrementFollowerCount increments the follower count for a pubkey
func (wm *WhitelistManager) IncrementFollowerCount(pubkey string) {
	currentCount, _ := wm.followerCounts.Load(pubkey)
	wm.followerCounts.Store(pubkey, currentCount+1)
}

// GetTier returns the tier level for a pubkey (0 = strict, 1 = elevated privileges)
func (wm *WhitelistManager) GetTier(pubkey string) int {
	if wm.IsWhitelisted(pubkey) || wm.IsTrusted(pubkey) {
		return 2 // Whitelisted users are effectively tier 2
	}

	followerCount := wm.GetFollowerCount(pubkey)
	if followerCount >= 5 {
		return 1 // Elevated tier
	}

	return 0 // Strict tier
}

// CheckRateLimit checks if a pubkey can publish an event of a given kind
func (wm *WhitelistManager) CheckRateLimit(pubkey string, kind int) (allowed bool, reason string) {
	// Whitelisted and trusted users bypass rate limits
	if wm.IsWhitelisted(pubkey) || wm.IsTrusted(pubkey) {
		return true, ""
	}

	// Get or create rate limit window
	window, _ := wm.rateLimitWindows.Load(pubkey)
	if window == nil {
		window = &RateLimitWindow{
			events:    make(map[int][]time.Time),
			lastClean: time.Now(),
		}
		wm.rateLimitWindows.Store(pubkey, window)
	}

	window.mu.Lock()
	defer window.mu.Unlock()

	now := time.Now()
	hourAgo := now.Add(-1 * time.Hour)

	// Clean old events
	if timestamps, exists := window.events[kind]; exists {
		var recent []time.Time
		for _, ts := range timestamps {
			if ts.After(hourAgo) {
				recent = append(recent, ts)
			}
		}
		window.events[kind] = recent
	}

	// Determine limits based on tier
	tier := wm.GetTier(pubkey)
	limit := wm.getRateLimitForKind(kind, tier)

	currentCount := len(window.events[kind])
	if currentCount >= limit {
		return false, fmt.Sprintf("rate limit exceeded: %d/%d %s per hour", currentCount, limit, getKindName(kind))
	}

	// Record this event
	window.events[kind] = append(window.events[kind], now)
	return true, ""
}

// getRateLimitForKind returns the rate limit for a specific kind based on tier
func (wm *WhitelistManager) getRateLimitForKind(kind int, tier int) int {
	if tier == 1 { // Elevated tier (5+ followers)
		switch kind {
		case 0:
			return 10
		case 1:
			return 100
		case 3:
			return 20
		case 6, 7:
			return 200
		default:
			return 100
		}
	}

	// Tier 0 (strict)
	switch kind {
	case 0:
		return 3
	case 1:
		return 30
	case 3:
		return 5
	case 6, 7:
		return 100
	default:
		return 50
	}
}

// CheckContentSpam checks if content violates spam rules
func (wm *WhitelistManager) CheckContentSpam(pubkey string, content string) (allowed bool, reason string) {
	// Whitelisted and trusted users bypass content filters
	if wm.IsWhitelisted(pubkey) || wm.IsTrusted(pubkey) {
		return true, ""
	}

	// Check for URLs (no links allowed for non-whitelisted)
	if containsURL(content) {
		return false, "non-whitelisted users cannot post URLs"
	}

	// Check for duplicate/similar content
	contentHash := hashContent(content)
	
	wm.recentContent.mu.Lock()
	defer wm.recentContent.mu.Unlock()

	if lastSeen, exists := wm.recentContent.hashes[contentHash]; exists {
		if time.Since(lastSeen) < 1*time.Hour {
			return false, "duplicate content posted too recently"
		}
	}

	// Store content hash
	wm.recentContent.hashes[contentHash] = time.Now()

	return true, ""
}

// containsURL checks if content contains URLs
func containsURL(content string) bool {
	lower := strings.ToLower(content)
	return strings.Contains(lower, "http://") || 
	       strings.Contains(lower, "https://") ||
	       strings.Contains(lower, "www.")
}

// hashContent creates a hash of content for duplicate detection
func hashContent(content string) string {
	// Normalize: lowercase, remove extra whitespace
	normalized := strings.ToLower(strings.TrimSpace(content))
	normalized = strings.Join(strings.Fields(normalized), " ")
	
	hash := sha256.Sum256([]byte(normalized))
	return fmt.Sprintf("%x", hash)
}

// getKindName returns a human-readable name for an event kind
func getKindName(kind int) string {
	switch kind {
	case 0:
		return "profile updates"
	case 1:
		return "notes"
	case 3:
		return "contact list updates"
	case 6:
		return "reposts"
	case 7:
		return "reactions"
	default:
		return fmt.Sprintf("kind %d events", kind)
	}
}

// cleanupLoop periodically cleans up old rate limit windows and content hashes
func (wm *WhitelistManager) cleanupLoop() {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		hourAgo := now.Add(-1 * time.Hour)

		// Clean up rate limit windows
		wm.rateLimitWindows.Range(func(pubkey string, window *RateLimitWindow) bool {
			window.mu.Lock()
			defer window.mu.Unlock()

			// Remove old timestamps
			for kind, timestamps := range window.events {
				var recent []time.Time
				for _, ts := range timestamps {
					if ts.After(hourAgo) {
						recent = append(recent, ts)
					}
				}
				if len(recent) > 0 {
					window.events[kind] = recent
				} else {
					delete(window.events, kind)
				}
			}

			window.lastClean = now
			return true
		})

		// Clean up recent content hashes
		wm.recentContent.mu.Lock()
		for hash, timestamp := range wm.recentContent.hashes {
			if now.Sub(timestamp) > 1*time.Hour {
				delete(wm.recentContent.hashes, hash)
			}
		}
		wm.recentContent.mu.Unlock()

		log.Printf("Cleaned up rate limit windows and recent content hashes")
	}
}

// HandleReportNonWhitelisted handles reports against non-whitelisted users
func (wm *WhitelistManager) HandleReportNonWhitelisted(reporterPubkey string, reportedPubkey string) (shouldBan bool) {
	// Only whitelisted or trusted users can report
	if !wm.IsWhitelisted(reporterPubkey) && !wm.IsTrusted(reporterPubkey) {
		return false
	}

	// Don't process reports against whitelisted/trusted users here
	if wm.IsWhitelisted(reportedPubkey) || wm.IsTrusted(reportedPubkey) {
		return false
	}

	tier := wm.GetTier(reportedPubkey)
	
	if tier == 0 {
		// Tier 0: Single report = instant ban
		log.Printf("Tier 0 user %s reported by %s - instant ban", reportedPubkey, reporterPubkey)
		return true
	}

	// Tier 1: Requires 3 reports
	currentCount, _ := wm.reportCounts.Load(reportedPubkey)
	newCount := currentCount + 1
	wm.reportCounts.Store(reportedPubkey, newCount)
	
	log.Printf("Report count for tier 1 user %s: %d/3", reportedPubkey, newCount)
	
	if newCount >= 3 {
		log.Printf("Tier 1 user %s reached 3 reports - banning", reportedPubkey)
		wm.reportCounts.Delete(reportedPubkey)
		return true
	}

	return false
}
