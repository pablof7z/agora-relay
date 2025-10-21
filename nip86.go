package main

import (
	"context"
	"fmt"
	"log"
	"net"

	"github.com/fiatjaf/khatru"
	"github.com/nbd-wtf/go-nostr/nip86"
)

func setupNIP86(relay *khatru.Relay, config *Config, whitelistMgr *WhitelistManager) {
	// Register the NIP-86 HTTP handler at /api/v1
	mux := relay.Router()
	mux.HandleFunc("/api/v1", relay.HandleNIP86)

	// Setup authentication - only trusted pubkeys can use the management API
	relay.ManagementAPI.RejectAPICall = append(relay.ManagementAPI.RejectAPICall,
		func(ctx context.Context, mp nip86.MethodParams) (reject bool, msg string) {
			// Get authenticated pubkey from context
			authedPubkey := khatru.GetAuthed(ctx)
			if authedPubkey == "" {
				return true, "authentication required"
			}

			// Only trusted pubkeys can access management API
			if !whitelistMgr.IsTrusted(authedPubkey) {
				return true, "only trusted pubkeys can access management API"
			}

			return false, ""
		},
	)

	// Ban pubkey
	relay.ManagementAPI.BanPubKey = func(ctx context.Context, pubkey string, reason string) error {
		log.Printf("NIP-86: Banning pubkey %s, reason: %s", pubkey, reason)
		whitelistMgr.Ban(pubkey)
		return nil
	}

	// List banned pubkeys
	relay.ManagementAPI.ListBannedPubKeys = func(ctx context.Context) ([]nip86.PubKeyReason, error) {
		banned := whitelistMgr.GetBannedList()
		result := make([]nip86.PubKeyReason, len(banned))
		for i, pubkey := range banned {
			result[i] = nip86.PubKeyReason{
				PubKey: pubkey,
				Reason: "banned via NIP-86 or reporting system",
			}
		}
		return result, nil
	}

	// Allow pubkey (add to whitelist)
	relay.ManagementAPI.AllowPubKey = func(ctx context.Context, pubkey string, reason string) error {
		log.Printf("NIP-86: Allowing pubkey %s, reason: %s", pubkey, reason)
		whitelistMgr.AddToWhitelist(pubkey)
		return nil
	}

	// List allowed pubkeys
	relay.ManagementAPI.ListAllowedPubKeys = func(ctx context.Context) ([]nip86.PubKeyReason, error) {
		whitelisted := whitelistMgr.GetWhitelistedPubkeys()
		result := make([]nip86.PubKeyReason, len(whitelisted))
		for i, pubkey := range whitelisted {
			result[i] = nip86.PubKeyReason{
				PubKey: pubkey,
				Reason: "whitelisted via trusted follows or NIP-86",
			}
		}
		return result, nil
	}

	// Stats endpoint
	relay.ManagementAPI.Stats = func(ctx context.Context) (nip86.Response, error) {
		whitelistStats := whitelistMgr.GetStats()

		stats := map[string]interface{}{
			"relay_name":         config.Relay.Name,
			"whitelisted_count":  whitelistStats["whitelisted_count"],
			"banned_count":       whitelistStats["banned_count"],
			"trusted_count":      whitelistStats["trusted_count"],
			"last_sync":          whitelistStats["last_sync"],
		}

		return nip86.Response{
			Result: stats,
		}, nil
	}

	// Change relay name
	relay.ManagementAPI.ChangeRelayName = func(ctx context.Context, name string) error {
		log.Printf("NIP-86: Changing relay name to: %s", name)
		relay.Info.Name = name
		return nil
	}

	// Change relay description
	relay.ManagementAPI.ChangeRelayDescription = func(ctx context.Context, desc string) error {
		log.Printf("NIP-86: Changing relay description to: %s", desc)
		relay.Info.Description = desc
		return nil
	}

	// Change relay icon
	relay.ManagementAPI.ChangeRelayIcon = func(ctx context.Context, icon string) error {
		log.Printf("NIP-86: Changing relay icon to: %s", icon)
		relay.Info.Icon = icon
		return nil
	}

	// Block IP (placeholder - not implemented in base whitelist manager)
	relay.ManagementAPI.BlockIP = func(ctx context.Context, ip net.IP, reason string) error {
		return fmt.Errorf("IP blocking not implemented yet")
	}

	// Unblock IP (placeholder - not implemented in base whitelist manager)
	relay.ManagementAPI.UnblockIP = func(ctx context.Context, ip net.IP, reason string) error {
		return fmt.Errorf("IP unblocking not implemented yet")
	}

	// List blocked IPs (placeholder - not implemented in base whitelist manager)
	relay.ManagementAPI.ListBlockedIPs = func(ctx context.Context) ([]nip86.IPReason, error) {
		return []nip86.IPReason{}, nil
	}

	log.Println("NIP-86 Management API enabled at /api/v1")
}
