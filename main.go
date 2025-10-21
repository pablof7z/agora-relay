package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fiatjaf/eventstore/sqlite3"
	"github.com/fiatjaf/khatru"
	"github.com/fiatjaf/khatru/policies"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
	"github.com/nbd-wtf/go-nostr/nip19"
)

func main() {
	configPath := flag.String("config", "config.json", "Path to configuration file")
	flag.Parse()

	// Load configuration
	config, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Create whitelist manager
	whitelistMgr := NewWhitelistManager(config)

	// Create language filter if configured
	langFilter, err := NewLanguageFilter(config.Policies.Languages)
	if err != nil {
		log.Fatalf("Failed to create language filter: %v", err)
	}

	// Create NIP-05 manager
	nip05Mgr := NewNIP05Manager(config)

	// Create relay instance
	relay := khatru.NewRelay()

	// Enable NIP-77 negentropy support
	relay.Negentropy = true

	// Set relay info from config
	setRelayInfo(relay, config)

	// Initialize storage backend
	storeEventFunc, err := setupStorage(relay, config)
	if err != nil {
		log.Fatalf("Failed to setup storage: %v", err)
	}

	// Setup event policies
	setupEventPolicies(relay, config, whitelistMgr, langFilter)

	// Setup filter policies
	setupFilterPolicies(relay, config, whitelistMgr)

	// Setup query result filtering (shadow ban for Tier 0 users)
	setupQueryFiltering(relay, whitelistMgr)

	// Setup event handlers for dynamic whitelisting and reporting
	setupEventHandlers(relay, whitelistMgr, nip05Mgr)

	// Setup NIP-86 management API
	setupNIP86(relay, config, whitelistMgr)

	// Setup NIP-05 endpoint
	setupNIP05(relay, nip05Mgr)

	// Create ingestion manager
	ingestionMgr := NewIngestionManager(config, whitelistMgr, langFilter, storeEventFunc)

	// Add stats endpoint
	setupStatsEndpoint(relay, whitelistMgr, ingestionMgr)

	// Create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Load existing kind 0 metadata for NIP-05
	go nip05Mgr.LoadExistingMetadata(ctx, relay)

	// Load existing kind 514 invitations for leaderboard
	go whitelistMgr.LoadExistingInvitations(ctx, relay.QueryEvents)

	// Start periodic whitelist sync
	go whitelistMgr.StartPeriodicSync(ctx)

	// Start periodic event ingestion
	go ingestionMgr.StartPeriodicIngestion(ctx)

	// Setup graceful shutdown
	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		log.Println("Shutting down...")
		cancel()
	}()

	// Start server with graceful shutdown
	serverAddr := fmt.Sprintf("%s:%d", config.Server.Host, config.Server.Port)
	server := &http.Server{
		Addr:    serverAddr,
		Handler: relay,
	}

	log.Printf("Starting Agora Relay on %s", serverAddr)
	log.Printf("Relay info: %s", config.Relay.Name)
	log.Printf("Trusted pubkeys: %d", len(config.Policies.TrustedPubkeys))
	if langFilter != nil {
		log.Printf("Language filtering enabled: %v", config.Policies.Languages)
	}

	// Start server in a goroutine
	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	// Wait for shutdown signal
	<-ctx.Done()

	// Graceful shutdown with timeout
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	log.Println("Gracefully shutting down server...")
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("Server forced to shutdown: %v", err)
	}

	log.Println("Server shutdown complete")
}

func setRelayInfo(relay *khatru.Relay, config *Config) {
	relay.Info.Name = config.Relay.Name
	relay.Info.Description = config.Relay.Description
	relay.Info.PubKey = config.Relay.PubKey
	relay.Info.Contact = config.Relay.Contact
	relay.Info.Icon = config.Relay.Icon
	// Convert []int to []any for SupportedNIPs
	supportedNips := make([]any, len(config.Relay.SupportedNips))
	for i, nip := range config.Relay.SupportedNips {
		supportedNips[i] = nip
	}
	relay.Info.SupportedNIPs = supportedNips
	relay.Info.Software = config.Relay.Software
	relay.Info.Version = config.Relay.Version
	relay.Info.RelayCountries = config.Relay.RelayCountries
	relay.Info.LanguageTags = config.Relay.LanguageTags
	relay.Info.Tags = config.Relay.Tags
	relay.Info.PostingPolicy = config.Relay.PostingPolicy

	// Set limitations
	relay.Info.Limitation = &nip11.RelayLimitationDocument{
		MaxMessageLength:    config.Relay.Limitation.MaxMessageLength,
		MaxSubscriptions:    config.Relay.Limitation.MaxSubscriptions,
		MaxLimit:            config.Relay.Limitation.MaxLimit,
		MaxSubidLength:      config.Relay.Limitation.MaxSubidLength,
		MaxEventTags:        config.Relay.Limitation.MaxEventTags,
		MaxContentLength:    config.Relay.Limitation.MaxContentLength,
		MinPowDifficulty:    config.Relay.Limitation.MinPowDifficulty,
		AuthRequired:        config.Relay.Limitation.AuthRequired,
		PaymentRequired:     config.Relay.Limitation.PaymentRequired,
		RestrictedWrites:    config.Relay.Limitation.RestrictedWrites,
		CreatedAtLowerLimit: int64(config.Relay.Limitation.CreatedAtLowerLimit),
		CreatedAtUpperLimit: int64(config.Relay.Limitation.CreatedAtUpperLimit),
	}
}

func setupStorage(relay *khatru.Relay, config *Config) (func(context.Context, *nostr.Event) error, error) {
	switch config.Storage.Backend {
	case "sqlite":
		db := sqlite3.SQLite3Backend{
			DatabaseURL: config.Storage.ConnectionString,
		}
		if err := db.Init(); err != nil {
			return nil, fmt.Errorf("failed to initialize SQLite: %w", err)
		}

		relay.StoreEvent = append(relay.StoreEvent, db.SaveEvent)
		relay.QueryEvents = append(relay.QueryEvents, db.QueryEvents)
		relay.DeleteEvent = append(relay.DeleteEvent, db.DeleteEvent)
		relay.ReplaceEvent = append(relay.ReplaceEvent, db.ReplaceEvent)

		log.Printf("Initialized SQLite storage: %s", config.Storage.ConnectionString)
		return db.SaveEvent, nil
	default:
		return nil, fmt.Errorf("unsupported storage backend: %s", config.Storage.Backend)
	}
}

func setupEventPolicies(relay *khatru.Relay, config *Config, whitelistMgr *WhitelistManager, langFilter *LanguageFilter) {
	relay.RejectEvent = append(relay.RejectEvent,
		// Built-in validation policies
		policies.ValidateKind,
		policies.PreventLargeTags(100),
		policies.PreventTimestampsInTheFuture(time.Minute*5),
		policies.PreventTimestampsInThePast(time.Hour*24*365*5), // 5 years

		// Ban check - reject banned pubkeys
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			// Check if banned
			if whitelistMgr.IsBanned(event.PubKey) {
				return true, "pubkey is banned"
			}

			return false, ""
		},

		// Language filter
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			if langFilter != nil {
				return langFilter.CheckEvent(ctx, event)
			}
			return false, ""
		},

		// Rate limiting for non-whitelisted users
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			allowed, reason := whitelistMgr.CheckRateLimit(event.PubKey, event.Kind)
			if !allowed {
				return true, reason
			}
			return false, ""
		},

		// Content spam filters for non-whitelisted users
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			// Only check kind 1 (notes) for content spam
			if event.Kind != 1 {
				return false, ""
			}

			allowed, reason := whitelistMgr.CheckContentSpam(event.PubKey, event.Content)
			if !allowed {
				return true, reason
			}
			return false, ""
		},

		// Prevent spam and abuse
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			// Limit content length to prevent spam
			if len(event.Content) > 10000 {
				return true, "content too long"
			}

			// Limit number of tags to prevent abuse
			// Kind 3 (contact lists) can have many p-tags for follows
			maxTags := 50
			if event.Kind == 3 {
				maxTags = 5000 // Allow up to 5000 follows in contact lists
			}

			if len(event.Tags) > maxTags {
				return true, "too many tags"
			}

			return false, ""
		},

		// Kind 514 invitation validation
		func(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
			if event.Kind != 514 {
				return false, ""
			}

			// Find the 'e' tag (invitation event id)
			var invitationEventID string
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "e" {
					invitationEventID = tag[1]
					break
				}
			}

			if invitationEventID == "" {
				return true, "kind 514 must have an 'e' tag referencing a kind 513 invitation"
			}

			// Find the 'code' tag
			var code string
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "code" {
					code = tag[1]
					break
				}
			}

			if code == "" {
				return true, "kind 514 must have a 'code' tag"
			}

			// Query the relay to verify the 513 event exists
			var invitation513 *nostr.Event
			for _, queryFn := range relay.QueryEvents {
				filter := nostr.Filter{
					IDs:   []string{invitationEventID},
					Kinds: []int{513},
					Limit: 1,
				}

				ch, err := queryFn(ctx, filter)
				if err != nil {
					continue
				}

				if ch != nil {
					for evt := range ch {
						invitation513 = evt
						break
					}
				}

				if invitation513 != nil {
					break
				}
			}

			if invitation513 == nil {
				return true, "referenced kind 513 invitation not found in relay"
			}

			// Verify the 514 event p-tags the pubkey of the 513 event
			var foundPTag bool
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "p" && tag[1] == invitation513.PubKey {
					foundPTag = true
					break
				}
			}

			if !foundPTag {
				return true, "kind 514 must p-tag the author of the referenced kind 513 invitation"
			}

			// Verify the code exists in the 513 event's code tags
			var codeExistsIn513 bool
			for _, tag := range invitation513.Tags {
				if len(tag) >= 2 && tag[0] == "code" && tag[1] == code {
					codeExistsIn513 = true
					break
				}
			}

			if !codeExistsIn513 {
				return true, "invalid code: code not found in referenced kind 513 invitation"
			}

			// Query for other 514 events with the same invitation
			// to check if this code has already been used
			for _, queryFn := range relay.QueryEvents {
				filter := nostr.Filter{
					Kinds: []int{514},
					Tags:  nostr.TagMap{"e": []string{invitationEventID}},
					Limit: 1000, // reasonable limit for invitation redemptions
				}

				ch, err := queryFn(ctx, filter)
				if err != nil {
					continue
				}

				if ch != nil {
					for evt := range ch {
						// Skip the current event if it's being checked
						if evt.ID == event.ID {
							continue
						}

						// Check if this existing 514 event uses the same code
						for _, tag := range evt.Tags {
							if len(tag) >= 2 && tag[0] == "code" && tag[1] == code {
								return true, "code already used: this invitation code has been redeemed"
							}
						}
					}
				}
				break // Only need to query once
			}

			return false, ""
		},
	)
}

func setupFilterPolicies(relay *khatru.Relay, config *Config, whitelistMgr *WhitelistManager) {
	relay.RejectFilter = append(relay.RejectFilter,
		// Built-in filter policies
		policies.NoComplexFilters,
		policies.NoEmptyFilters,

		// Custom filter policy - allow reasonable queries
		func(ctx context.Context, filter nostr.Filter) (reject bool, msg string) {
			// Limit query complexity
			if filter.Limit > 1000 {
				return true, "limit too high"
			}

			// Prevent queries that are too broad
			if len(filter.Authors) == 0 && len(filter.Kinds) == 0 && len(filter.IDs) == 0 && len(filter.Tags) == 0 {
				return true, "filter too broad"
			}

			return false, ""
		},

		// Kind 513 restriction - only authors can read their own events (auth required)
		func(ctx context.Context, filter nostr.Filter) (reject bool, msg string) {
			// Check if filter includes kind 513
			includesKind513 := false
			for _, kind := range filter.Kinds {
				if kind == 513 {
					includesKind513 = true
					break
				}
			}

			if !includesKind513 {
				return false, "" // Not querying kind 513, allow
			}

			// Allow queries by #d tag without authentication (for invite links)
			if dTags, hasDTag := filter.Tags["d"]; hasDTag && len(dTags) > 0 {
				return false, "" // Someone with an invite link can query by #d tag
			}

			// For all other kind 513 queries, require authentication
			authedPubkey := khatru.GetAuthed(ctx)
			if authedPubkey == "" {
				return true, "auth-required: kind 513 events require authentication"
			}

			// If not querying by #d tag, check if authenticated user is querying their own events
			if len(filter.Authors) == 0 {
				// No author filter specified, but kind 513 requested
				return true, "restricted: kind 513 events can only be queried by their author"
			}

			// Verify all authors in the filter match the authenticated pubkey
			for _, author := range filter.Authors {
				if author != authedPubkey {
					return true, "restricted: you can only query your own kind 513 events"
				}
			}

			return false, "" // Authenticated user querying their own kind 513 events
		},
	)
}

func setupQueryFiltering(relay *khatru.Relay, whitelistMgr *WhitelistManager) {
	// Wrap the existing QueryEvents functions to filter results
	originalQueryFuncs := relay.QueryEvents
	relay.QueryEvents = make([]func(context.Context, nostr.Filter) (chan *nostr.Event, error), 0)

	for _, originalQueryFn := range originalQueryFuncs {
		queryFn := originalQueryFn // capture for closure
		wrappedQuery := func(ctx context.Context, filter nostr.Filter) (chan *nostr.Event, error) {
			originalCh, err := queryFn(ctx, filter)
			if err != nil || originalCh == nil {
				return originalCh, err
			}

			// Create filtered channel
			filteredCh := make(chan *nostr.Event)

			go func() {
				defer close(filteredCh)

				for event := range originalCh {
					// Always pass through whitelisted and trusted users
					if whitelistMgr.IsWhitelisted(event.PubKey) || whitelistMgr.IsTrusted(event.PubKey) {
						filteredCh <- event
						continue
					}

					// Get tier for non-whitelisted user
					tier := whitelistMgr.GetTier(event.PubKey)

					// Tier 1 (5+ followers): All events visible
					if tier >= 1 {
						filteredCh <- event
						continue
					}

					// Tier 0 (0-4 followers): Check for shadow ban
					// If user has at least 1 follower, they are NOT shadow banned
					followerCount := whitelistMgr.GetFollowerCount(event.PubKey)
					if followerCount > 0 {
						// Has at least 1 whitelisted follower - not shadow banned
						filteredCh <- event
						continue
					}

					// True Tier 0 (0 followers): Shadow ban kind 1 unless explicitly requested
					if event.Kind != 1 {
						// Non-kind-1 events always visible (profiles, contact lists, etc.)
						filteredCh <- event
						continue
					}

					// For kind 1 events from users with 0 followers, only show if:
					// 1. Author explicitly in filter
					authorExplicit := false
					for _, author := range filter.Authors {
						if author == event.PubKey {
							authorExplicit = true
							break
						}
					}

					if authorExplicit {
						filteredCh <- event
						continue
					}

					// 2. Event is a reply to a whitelisted user's event
					isReply := false
					for _, tag := range event.Tags {
						if len(tag) >= 2 && (tag[0] == "e" || tag[0] == "a") {
							// TODO: Could check if the referenced event is from a whitelisted user
							// For now, allow all replies through
							isReply = true
							break
						}
					}

					if isReply {
						filteredCh <- event
						continue
					}

					// Otherwise, shadow ban this event (don't send it)
				}
			}()

			return filteredCh, nil
		}

		relay.QueryEvents = append(relay.QueryEvents, wrappedQuery)
	}

	log.Println("Query result filtering enabled (shadow ban for users with 0 followers)")
}

func setupEventHandlers(relay *khatru.Relay, whitelistMgr *WhitelistManager, nip05Mgr *NIP05Manager) {
	relay.StoreEvent = append(relay.StoreEvent, func(ctx context.Context, event *nostr.Event) error {
		// Handle kind 0 (metadata) - register NIP-05 name
		if event.Kind == 0 {
			nip05Mgr.HandleKind0Event(ctx, event)
		}

		// Handle kind 514 (invitation redemption) - whitelist the sender and record invitation
		if event.Kind == 514 {
			log.Printf("Kind 514 invitation redemption from %s, adding to whitelist", event.PubKey)
			whitelistMgr.AddToWhitelist(event.PubKey)

			// Find the inviter's pubkey from the p-tag and record the invitation
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "p" {
					inviterPubkey := tag[1]
					whitelistMgr.RecordInvitation(inviterPubkey)
					break // Only one p-tag should point to the inviter
				}
			}
		}

		// Handle p-tag whitelisting and follower counting for whitelisted pubkeys
		if whitelistMgr.IsWhitelisted(event.PubKey) || whitelistMgr.IsTrusted(event.PubKey) {
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "p" {
					pubkeyToWhitelist := tag[1]

					// Validate pubkey format
					var normalizedPubkey string
					if len(pubkeyToWhitelist) == 64 {
						normalizedPubkey = pubkeyToWhitelist
					} else if prefix, data, err := nip19.Decode(pubkeyToWhitelist); err == nil && prefix == "npub" {
						if pubkey, ok := data.(string); ok {
							normalizedPubkey = pubkey
						}
					}

					if normalizedPubkey != "" {
						whitelistMgr.AddToWhitelist(normalizedPubkey)
						// Track follower count for non-whitelisted users
						if !whitelistMgr.IsWhitelisted(normalizedPubkey) && !whitelistMgr.IsTrusted(normalizedPubkey) {
							whitelistMgr.IncrementFollowerCount(normalizedPubkey)
						}
					}
				}
			}
		}

		// Handle kind 1984 (reporting) events
		if event.Kind == 1984 {
			for _, tag := range event.Tags {
				if len(tag) >= 2 && tag[0] == "p" {
					reportedPubkey := tag[1]

					// Validate and normalize pubkey
					var normalizedPubkey string
					if len(reportedPubkey) == 64 {
						normalizedPubkey = reportedPubkey
					} else if prefix, data, err := nip19.Decode(reportedPubkey); err == nil && prefix == "npub" {
						if pubkey, ok := data.(string); ok {
							normalizedPubkey = pubkey
						}
					}

					if normalizedPubkey != "" {
						// Check if this is a report against a non-whitelisted user
						shouldBan := whitelistMgr.HandleReportNonWhitelisted(event.PubKey, normalizedPubkey)
						if shouldBan {
							// Ban and delete all content from this pubkey
							whitelistMgr.BanPubkey(normalizedPubkey, "reported by whitelisted user")

							// Delete all events from this pubkey
							go deleteAllEventsFrom(ctx, relay, normalizedPubkey)
						} else {
							// Fall back to regular whitelisted user report handling
							whitelistMgr.HandleReport(event.PubKey, normalizedPubkey)
						}
					}
				}
			}
		}

		return nil
	})
}

// deleteAllEventsFrom deletes all events from a specific pubkey
func deleteAllEventsFrom(ctx context.Context, relay *khatru.Relay, pubkey string) {
	log.Printf("Deleting all events from banned pubkey %s", pubkey)

	// Query all events from this pubkey
	for _, queryFn := range relay.QueryEvents {
		filter := nostr.Filter{
			Authors: []string{pubkey},
			Limit:   10000,
		}

		ch, err := queryFn(ctx, filter)
		if err != nil {
			log.Printf("Failed to query events for deletion: %v", err)
			continue
		}

		if ch == nil {
			continue
		}

		count := 0
		for event := range ch {
			// Delete this event
			for _, deleteFn := range relay.DeleteEvent {
				deleteFn(ctx, event)
			}
			count++
		}

		log.Printf("Deleted %d events from banned pubkey %s", count, pubkey)
		break
	}
}

func setupNIP05(relay *khatru.Relay, nip05Mgr *NIP05Manager) {
	mux := relay.Router()
	mux.HandleFunc("/.well-known/nostr.json", nip05Mgr.ServeHTTP)
	log.Println("NIP-05 endpoint registered at /.well-known/nostr.json")
}

func setupStatsEndpoint(relay *khatru.Relay, whitelistMgr *WhitelistManager, ingestionMgr *IngestionManager) {
	mux := relay.Router()

	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		whitelistStats := whitelistMgr.GetStats()
		ingestionStats := ingestionMgr.GetStats()

		w.Header().Set("Content-Type", "text/html")

		html := `<!DOCTYPE html>
<html>
<head>
    <title>Relay Statistics</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; }
        .stats-card { background: white; padding: 20px; border-radius: 8px; margin: 20px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1 { color: #333; }
        h2 { color: #666; border-bottom: 2px solid #4CAF50; padding-bottom: 10px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #4CAF50; color: white; }
        tr:hover { background-color: #f5f5f5; }
        .metric { display: flex; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid #eee; }
        .metric-label { font-weight: bold; color: #666; }
        .metric-value { color: #333; }
    </style>
</head>
<body>
    <div class="container">
        <h1>` + relay.Info.Name + ` - Statistics</h1>

        <div class="stats-card">
            <h2>Whitelist Statistics</h2>
            <div class="metric">
                <span class="metric-label">Whitelisted Pubkeys (Follow Intersection):</span>
                <span class="metric-value">%d</span>
            </div>
            <div class="metric">
                <span class="metric-label">Dynamically Whitelisted Pubkeys (Kind 514 / P-tags):</span>
                <span class="metric-value">%d</span>
            </div>
            <div class="metric">
                <span class="metric-label">Banned Pubkeys:</span>
                <span class="metric-value">%d</span>
            </div>
            <div class="metric">
                <span class="metric-label">Trusted Pubkeys:</span>
                <span class="metric-value">%d</span>
            </div>
            <div class="metric">
                <span class="metric-label">Last Whitelist Sync:</span>
                <span class="metric-value">%s</span>
            </div>
        </div>

        <div class="stats-card">
            <h2>Ingestion Statistics</h2>
            <div class="metric">
                <span class="metric-label">Total Events Ingested:</span>
                <span class="metric-value">%d</span>
            </div>
            <div class="metric">
                <span class="metric-label">Last Ingestion Sync:</span>
                <span class="metric-value">%s</span>
            </div>
            <div class="metric">
                <span class="metric-label">Sync In Progress:</span>
                <span class="metric-value">%v</span>
            </div>
        </div>

        <div class="stats-card">
            <h2>Events Per Pubkey</h2>
            <table>
                <thead>
                    <tr>
                        <th>Pubkey</th>
                        <th>Event Count</th>
                    </tr>
                </thead>
                <tbody>
                    %s
                </tbody>
            </table>
        </div>
    </div>
</body>
</html>`

		// Build pubkey event count table
		var tableRows string
		ingestionMgr.eventCounts.Range(func(pubkey string, count int64) bool {
			shortPubkey := pubkey
			if len(pubkey) > 16 {
				shortPubkey = pubkey[:8] + "..." + pubkey[len(pubkey)-8:]
			}
			tableRows += fmt.Sprintf("<tr><td>%s</td><td>%d</td></tr>\n", shortPubkey, count)
			return true
		})

		if tableRows == "" {
			tableRows = "<tr><td colspan='2'>No events ingested yet</td></tr>"
		}

		lastSync := whitelistStats["last_sync"].(time.Time)
		lastSyncStr := "Never"
		if !lastSync.IsZero() {
			lastSyncStr = lastSync.Format(time.RFC822)
		}

		lastIngestionSync := ingestionStats["last_sync"].(time.Time)
		lastIngestionSyncStr := "Never"
		if !lastIngestionSync.IsZero() {
			lastIngestionSyncStr = lastIngestionSync.Format(time.RFC822)
		}

		response := fmt.Sprintf(html,
			whitelistStats["whitelisted_count"],
			whitelistStats["dynamic_whitelisted_count"],
			whitelistStats["banned_count"],
			whitelistStats["trusted_count"],
			lastSyncStr,
			ingestionStats["total_events_ingested"],
			lastIngestionSyncStr,
			ingestionStats["sync_in_progress"],
			tableRows,
		)

		w.Write([]byte(response))
	})

	mux.HandleFunc("/leaderboard", func(w http.ResponseWriter, r *http.Request) {
		leaderboard := whitelistMgr.GetInvitationLeaderboard(100)

		w.Header().Set("Content-Type", "text/html")

		html := `<!DOCTYPE html>
<html>
<head>
    <title>Invitation Leaderboard - ` + relay.Info.Name + `</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            min-height: 100vh;
            padding: 20px;
        }

        .container {
            max-width: 1000px;
            margin: 0 auto;
        }

        .header {
            text-align: center;
            color: white;
            margin-bottom: 40px;
            animation: fadeInDown 0.8s ease;
        }

        .header h1 {
            font-size: 3.5rem;
            font-weight: 800;
            margin-bottom: 10px;
            text-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
        }

        .header .trophy {
            font-size: 4rem;
            margin-bottom: 20px;
            animation: bounce 2s infinite;
        }

        .header p {
            font-size: 1.2rem;
            opacity: 0.95;
        }

        .leaderboard-card {
            background: white;
            border-radius: 20px;
            padding: 30px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
            animation: fadeInUp 0.8s ease;
        }

        .podium {
            display: flex;
            justify-content: center;
            align-items: flex-end;
            gap: 20px;
            margin-bottom: 40px;
            padding: 20px;
        }

        .podium-place {
            flex: 1;
            text-align: center;
            animation: scaleIn 0.6s ease;
        }

        .podium-place.first {
            order: 2;
        }

        .podium-place.second {
            order: 1;
        }

        .podium-place.third {
            order: 3;
        }

        .podium-avatar {
            width: 100px;
            height: 100px;
            border-radius: 50%%;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 15px;
            font-size: 2.5rem;
            box-shadow: 0 8px 20px rgba(0, 0, 0, 0.2);
            position: relative;
        }

        .podium-place.first .podium-avatar {
            width: 130px;
            height: 130px;
            background: linear-gradient(135deg, #f093fb 0%%, #f5576c 100%%);
        }

        .podium-place.second .podium-avatar {
            width: 110px;
            height: 110px;
            background: linear-gradient(135deg, #4facfe 0%%, #00f2fe 100%%);
        }

        .podium-place.third .podium-avatar {
            width: 100px;
            height: 100px;
            background: linear-gradient(135deg, #43e97b 0%%, #38f9d7 100%%);
        }

        .rank-badge {
            position: absolute;
            top: -10px;
            right: -10px;
            width: 35px;
            height: 35px;
            border-radius: 50%%;
            background: #fff;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 800;
            font-size: 1.2rem;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.2);
        }

        .podium-place.first .rank-badge {
            background: linear-gradient(135deg, #FFD700, #FFA500);
            color: white;
            font-size: 1.5rem;
        }

        .podium-place.second .rank-badge {
            background: linear-gradient(135deg, #C0C0C0, #808080);
            color: white;
        }

        .podium-place.third .rank-badge {
            background: linear-gradient(135deg, #CD7F32, #8B4513);
            color: white;
        }

        .podium-name {
            font-weight: 700;
            font-size: 0.9rem;
            margin-bottom: 8px;
            color: #333;
            word-break: break-all;
        }

        .podium-place.first .podium-name {
            font-size: 1.1rem;
        }

        .podium-count {
            display: inline-block;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: 700;
            font-size: 1rem;
        }

        .podium-place.first .podium-count {
            font-size: 1.2rem;
            padding: 10px 20px;
        }

        .rest-list {
            margin-top: 30px;
        }

        .list-item {
            display: flex;
            align-items: center;
            padding: 20px;
            margin-bottom: 12px;
            background: linear-gradient(135deg, #f5f7fa 0%%, #c3cfe2 100%%);
            border-radius: 15px;
            transition: all 0.3s ease;
            animation: slideInRight 0.5s ease;
        }

        .list-item:hover {
            transform: translateX(5px);
            box-shadow: 0 5px 15px rgba(0, 0, 0, 0.1);
        }

        .rank {
            font-size: 1.5rem;
            font-weight: 800;
            color: #667eea;
            min-width: 50px;
            text-align: center;
        }

        .avatar {
            width: 50px;
            height: 50px;
            border-radius: 50%%;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            display: flex;
            align-items: center;
            justify-content: center;
            margin-right: 20px;
            font-size: 1.5rem;
        }

        .info {
            flex: 1;
        }

        .name {
            font-weight: 700;
            font-size: 0.95rem;
            color: #333;
            margin-bottom: 4px;
            word-break: break-all;
        }

        .pubkey {
            font-size: 0.75rem;
            color: #666;
            font-family: 'Courier New', monospace;
        }

        .count {
            font-size: 1.3rem;
            font-weight: 800;
            color: #667eea;
            margin-left: 20px;
        }

        .empty-state {
            text-align: center;
            padding: 60px 20px;
            color: #666;
        }

        .empty-state .icon {
            font-size: 4rem;
            margin-bottom: 20px;
            opacity: 0.5;
        }

        .back-link {
            display: inline-block;
            margin-top: 30px;
            padding: 12px 30px;
            background: white;
            color: #667eea;
            text-decoration: none;
            border-radius: 25px;
            font-weight: 700;
            transition: all 0.3s ease;
        }

        .back-link:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(0, 0, 0, 0.2);
        }

        @keyframes fadeInDown {
            from {
                opacity: 0;
                transform: translateY(-30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes bounce {
            0%%, 100%% {
                transform: translateY(0);
            }
            50%% {
                transform: translateY(-10px);
            }
        }

        @keyframes scaleIn {
            from {
                opacity: 0;
                transform: scale(0.8);
            }
            to {
                opacity: 1;
                transform: scale(1);
            }
        }

        @keyframes slideInRight {
            from {
                opacity: 0;
                transform: translateX(-20px);
            }
            to {
                opacity: 1;
                transform: translateX(0);
            }
        }

        @media (max-width: 768px) {
            .header h1 {
                font-size: 2.5rem;
            }

            .podium {
                flex-direction: column;
                align-items: center;
            }

            .podium-place {
                width: 100%%;
                max-width: 300px;
            }

            .podium-place.first,
            .podium-place.second,
            .podium-place.third {
                order: unset;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="trophy">🏆</div>
            <h1>Invitation Leaderboard</h1>
            <p>Top inviters of ` + relay.Info.Name + `</p>
        </div>

        <div class="leaderboard-card">
%s
        </div>

        <div style="text-align: center;">
            <a href="/" class="back-link">← Back to Home</a>
        </div>
    </div>
</body>
</html>`

		var content string

		if len(leaderboard) == 0 {
			content = `
            <div class="empty-state">
                <div class="icon">📭</div>
                <h2>No invitations yet!</h2>
                <p>Be the first to invite someone to join the relay.</p>
            </div>`
		} else {
			// Build podium for top 3
			var podiumHTML string
			if len(leaderboard) >= 1 {
				podiumHTML = "<div class=\"podium\">\n"

				medals := []string{"🥇", "🥈", "🥉"}
				classes := []string{"first", "second", "third"}

				for i := 0; i < 3 && i < len(leaderboard); i++ {
					entry := leaderboard[i]
					podiumHTML += fmt.Sprintf(`
                <div class="podium-place %s">
                    <div class="podium-avatar">
                        <span class="rank-badge">%d</span>
                        %s
                    </div>
                    <div class="podium-name">%s</div>
                    <div class="podium-count">%d invites</div>
                </div>`, classes[i], i+1, medals[i], entry.ShortPubkey, entry.InvitationCount)
				}

				podiumHTML += "</div>\n"
			}

			// Build rest of the list
			var listHTML string
			if len(leaderboard) > 3 {
				listHTML = "<div class=\"rest-list\">\n"
				for i := 3; i < len(leaderboard); i++ {
					entry := leaderboard[i]
					listHTML += fmt.Sprintf(`
                <div class="list-item" style="animation-delay: %dms;">
                    <div class="rank">%d</div>
                    <div class="avatar">👤</div>
                    <div class="info">
                        <div class="pubkey">%s</div>
                    </div>
                    <div class="count">%d</div>
                </div>`, i*50, i+1, entry.ShortPubkey, entry.InvitationCount)
				}
				listHTML += "</div>\n"
			}

			content = podiumHTML + listHTML
		}

		response := fmt.Sprintf(html, content)
		w.Write([]byte(response))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		html := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <title>%s</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .stats { background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .policy { background: #e8f4f8; padding: 15px; border-radius: 8px; margin: 10px 0; }
    </style>
</head>
<body>
    <h1>%s</h1>
    <p>%s</p>
    
    <div class="stats">
        <h3>Relay Statistics</h3>
        <p>Visit <a href="/stats">/stats</a> for detailed statistics</p>
        <p>View the <a href="/leaderboard">🏆 Invitation Leaderboard</a></p>
    </div>

    <div class="policy">
        <h3>Relay Policies</h3>
        <ul>
            <li>Only whitelisted pubkeys can post events</li>
            <li>Pubkeys are whitelisted based on follows from trusted pubkeys</li>
            <li>P-tagging by whitelisted pubkeys adds new pubkeys to whitelist</li>
            <li>10 reports (kind 1984) from whitelisted pubkeys removes from whitelist</li>
            <li>1 report from trusted pubkey permanently bans</li>
        </ul>
    </div>

    <p><a href="/.well-known/nostr.json">NIP-11 Information</a></p>
</body>
</html>`, relay.Info.Name, relay.Info.Name, relay.Info.Description)
		
		w.Write([]byte(html))
	})
}