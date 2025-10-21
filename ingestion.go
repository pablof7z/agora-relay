package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/puzpuzpuz/xsync/v3"
)

type IngestionManager struct {
	config         *Config
	whitelistMgr   *WhitelistManager
	langFilter     *LanguageFilter
	storeEvent     func(context.Context, *nostr.Event) error
	eventCounts    *xsync.MapOf[string, int64]

	mu             sync.RWMutex
	lastSyncTime   time.Time
	syncInProgress bool
}

func NewIngestionManager(
	config *Config,
	whitelistMgr *WhitelistManager,
	langFilter *LanguageFilter,
	storeEvent func(context.Context, *nostr.Event) error,
) *IngestionManager {
	return &IngestionManager{
		config:       config,
		whitelistMgr: whitelistMgr,
		langFilter:   langFilter,
		storeEvent:   storeEvent,
		eventCounts:  xsync.NewMapOf[string, int64](),
	}
}

func (im *IngestionManager) StartPeriodicIngestion(ctx context.Context) {
	// Initial ingestion
	if err := im.IngestEvents(ctx); err != nil {
		log.Printf("Initial event ingestion failed: %v", err)
	}

	// Periodic ingestion every 10 minutes
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("Stopping periodic event ingestion")
			return
		case <-ticker.C:
			if err := im.IngestEvents(ctx); err != nil {
				log.Printf("Periodic event ingestion failed: %v", err)
			}
		}
	}
}

func (im *IngestionManager) IngestEvents(ctx context.Context) error {
	im.mu.Lock()
	if im.syncInProgress {
		im.mu.Unlock()
		return nil
	}
	im.syncInProgress = true
	im.mu.Unlock()

	defer func() {
		im.mu.Lock()
		im.syncInProgress = false
		im.lastSyncTime = time.Now()
		im.mu.Unlock()
	}()

	log.Printf("Starting event ingestion from whitelisted pubkeys")

	// Get all whitelisted pubkeys
	whitelistedPubkeys := make([]string, 0)
	im.whitelistMgr.whitelist.Range(func(pubkey string, whitelisted bool) bool {
		if whitelisted {
			whitelistedPubkeys = append(whitelistedPubkeys, pubkey)
		}
		return true
	})

	if len(whitelistedPubkeys) == 0 {
		log.Printf("No whitelisted pubkeys to ingest events from")
		return nil
	}

	log.Printf("Ingesting events from %d whitelisted pubkeys", len(whitelistedPubkeys))

	// Ingest from each bootstrap relay
	for _, relayURL := range im.config.Policies.BootstrapRelays {
		if err := im.ingestFromRelay(ctx, relayURL, whitelistedPubkeys); err != nil {
			log.Printf("Failed to ingest from relay %s: %v", relayURL, err)
			continue
		}
	}

	log.Printf("Event ingestion completed")
	return nil
}

func (im *IngestionManager) ingestFromRelay(ctx context.Context, relayURL string, pubkeys []string) error {
	relay, err := nostr.RelayConnect(ctx, relayURL)
	if err != nil {
		return err
	}
	defer relay.Close()

	// Query for recent events from whitelisted pubkeys
	// Split into batches to avoid overloading the relay
	batchSize := 100
	for i := 0; i < len(pubkeys); i += batchSize {
		end := i + batchSize
		if end > len(pubkeys) {
			end = len(pubkeys)
		}
		batch := pubkeys[i:end]

		since := nostr.Timestamp(time.Now().Add(-7 * 24 * time.Hour).Unix())
		filter := nostr.Filter{
			Authors: batch,
			Kinds:   []int{1, 6, 30023, 1111}, // Note, repost, article, generic reply
			Limit:   500,
			Since:   &since, // Last 7 days
		}

		queryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		events, err := relay.QuerySync(queryCtx, filter)
		cancel()

		if err != nil {
			log.Printf("Failed to query relay %s: %v", relayURL, err)
			continue
		}

		log.Printf("Fetched %d events from %s (batch %d/%d)", len(events), relayURL, (i/batchSize)+1, (len(pubkeys)+batchSize-1)/batchSize)

		// Process and store events
		for _, event := range events {
			if err := im.processEvent(ctx, event); err != nil {
				log.Printf("Failed to process event %s: %v", event.ID, err)
			}
		}
	}

	return nil
}

func (im *IngestionManager) processEvent(ctx context.Context, event *nostr.Event) error {
	// Apply language filter if configured
	if im.langFilter != nil {
		if reject, msg := im.langFilter.CheckEvent(ctx, event); reject {
			log.Printf("Event %s rejected by language filter: %s", event.ID, msg)
			return nil
		}
	}

	// Store the event
	if err := im.storeEvent(ctx, event); err != nil {
		return err
	}

	// Update event count for this pubkey
	im.eventCounts.Compute(event.PubKey, func(oldValue int64, loaded bool) (newValue int64, delete bool) {
		return oldValue + 1, false
	})

	return nil
}

func (im *IngestionManager) GetEventCount(pubkey string) int64 {
	count, _ := im.eventCounts.Load(pubkey)
	return count
}

func (im *IngestionManager) GetStats() map[string]interface{} {
	im.mu.RLock()
	defer im.mu.RUnlock()

	totalEvents := int64(0)
	im.eventCounts.Range(func(key string, value int64) bool {
		totalEvents += value
		return true
	})

	return map[string]interface{}{
		"total_events_ingested": totalEvents,
		"last_sync":             im.lastSyncTime,
		"sync_in_progress":      im.syncInProgress,
	}
}
