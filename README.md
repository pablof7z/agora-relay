# Agora Relay

A Nostr relay built with [Khatru](https://khatru.nostr.technology/) that implements sophisticated whitelisting policies based on trusted pubkey follows.

## Features

- **Trusted Pubkey System**: Define a list of trusted pubkeys whose follows determine the initial whitelist
- **Dynamic Whitelisting**: P-tagging by whitelisted users automatically adds new pubkeys to the whitelist
- **Community Moderation**: 10 reports (kind 1984) from whitelisted users removes a pubkey from the whitelist
- **Trusted Moderation**: A single report from a trusted pubkey permanently bans a user
- **Configurable NIP-11**: All relay information is configurable via JSON config file
- **Multiple Relay Support**: Same binary can run multiple distinct relays with different configurations

## Quick Start

1. **Copy and configure the example config:**
   ```bash
   cp config.example.json config.json
   # Edit config.json with your relay settings
   ```

2. **Build and run:**
   ```bash
   go build -o agora-relay
   ./agora-relay -config config.json
   ```

3. **Test the relay:**
   ```bash
   curl http://localhost:3334/.well-known/nostr.json
   ```

## Configuration

The relay is configured via a JSON file. Key sections:

### Relay Info (NIP-11)
```json
{
  "relay": {
    "name": "My Relay",
    "description": "A curated Nostr relay",
    "pubkey": "your-relay-pubkey-hex",
    "contact": "admin@example.com"
  }
}
```

### Policies
```json
{
  "policies": {
    "trusted_pubkeys": [
      "pubkey1",
      "pubkey2"
    ],
    "report_threshold": 10,
    "sync_interval": "1h",
    "bootstrap_relays": [
      "wss://relay.damus.io",
      "wss://nos.lol"
    ]
  }
}
```

### Server Settings
```json
{
  "server": {
    "host": "0.0.0.0",
    "port": 3334
  }
}
```

## How It Works

### Initial Whitelist
1. At startup, the relay fetches kind:3 (contact list) events from all trusted pubkeys
2. It finds the intersection of all follow lists - pubkeys followed by ALL trusted pubkeys
3. These pubkeys form the initial whitelist

### Dynamic Whitelisting
- When a whitelisted pubkey publishes an event with p-tags, those tagged pubkeys are added to the whitelist
- This allows the community to organically grow the whitelist

### Moderation System
- **Community Reports**: When 10 whitelisted pubkeys publish kind 1984 events p-tagging someone, that pubkey is removed from whitelist
- **Trusted Reports**: When 1 trusted pubkey publishes a kind 1984 event p-tagging someone, that pubkey is permanently banned

### Periodic Sync
- The relay periodically re-syncs the whitelist by fetching fresh follow lists from trusted pubkeys
- Sync interval is configurable (default: 1 hour)

## API Endpoints

- `/.well-known/nostr.json` - NIP-11 relay information
- `/stats` - JSON statistics about whitelist status
- `/` - HTML information page

## Storage

Currently supports SQLite backend via eventstore. The database file location is configurable.

## Running Multiple Relays

You can run multiple relay instances with different configurations:

```bash
./agora-relay -config relay1.json &
./agora-relay -config relay2.json &
```

Each relay can have different trusted pubkeys, policies, and NIP-11 information.

## Development

### Building
```bash
go mod tidy
go build -o agora-relay
```

### Testing
```bash
go test ./...
```

## License

MIT License - see LICENSE file for details.

## Architecture

The relay is built on:
- **Khatru**: Nostr relay framework
- **go-nostr**: Nostr protocol implementation
- **eventstore**: Event storage abstraction (SQLite backend)

Key components:
- `config.go`: Configuration management
- `whitelist.go`: Whitelist management and sync logic
- `main.go`: Relay setup and event policies