package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type RelayInfo struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	PubKey         string   `json:"pubkey"`
	Contact        string   `json:"contact"`
	Icon           string   `json:"icon"`
	SupportedNips  []int    `json:"supported_nips"`
	Software       string   `json:"software"`
	Version        string   `json:"version"`
	RelayCountries []string `json:"relay_countries"`
	LanguageTags   []string `json:"language_tags"`
	Tags           []string `json:"tags"`
	PostingPolicy  string   `json:"posting_policy"`
	Limitation     struct {
		MaxMessageLength     int  `json:"max_message_length"`
		MaxSubscriptions     int  `json:"max_subscriptions"`
		MaxFilters           int  `json:"max_filters"`
		MaxLimit             int  `json:"max_limit"`
		MaxSubidLength       int  `json:"max_subid_length"`
		MaxEventTags         int  `json:"max_event_tags"`
		MaxContentLength     int  `json:"max_content_length"`
		MinPowDifficulty     int  `json:"min_pow_difficulty"`
		AuthRequired         bool `json:"auth_required"`
		PaymentRequired      bool `json:"payment_required"`
		RestrictedWrites     bool `json:"restricted_writes"`
		CreatedAtLowerLimit  int  `json:"created_at_lower_limit"`
		CreatedAtUpperLimit  int  `json:"created_at_upper_limit"`
	} `json:"limitation"`
}

type ServerConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	ReadTimeout  string `json:"read_timeout"`
	WriteTimeout string `json:"write_timeout"`
}

type PoliciesConfig struct {
	TrustedPubkeys     []string `json:"trusted_pubkeys"`
	ReportThreshold    int      `json:"report_threshold"`
	MaxFollowListSize  int      `json:"max_follow_list_size"`
	SyncInterval       string   `json:"sync_interval"`
	BootstrapRelays    []string `json:"bootstrap_relays"`
	Languages          []string `json:"languages,omitempty"`
}

type StorageConfig struct {
	Backend           string `json:"backend"`
	ConnectionString  string `json:"connection_string"`
	MaxConnections    int    `json:"max_connections"`
	ConnectionTimeout string `json:"connection_timeout"`
}

type LoggingConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
	Output string `json:"output"`
}

type Config struct {
	Relay    RelayInfo      `json:"relay"`
	Server   ServerConfig   `json:"server"`
	Policies PoliciesConfig `json:"policies"`
	Storage  StorageConfig  `json:"storage"`
	Logging  LoggingConfig  `json:"logging"`
}

func LoadConfig(configPath string) (*Config, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	// Validate required fields
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &config, nil
}

func validateConfig(config *Config) error {
	if len(config.Policies.TrustedPubkeys) == 0 {
		return fmt.Errorf("at least one trusted pubkey must be specified")
	}

	if config.Policies.ReportThreshold <= 0 {
		return fmt.Errorf("report threshold must be greater than 0")
	}

	if config.Server.Port <= 0 || config.Server.Port > 65535 {
		return fmt.Errorf("server port must be between 1 and 65535")
	}

	// Validate sync interval can be parsed
	if _, err := time.ParseDuration(config.Policies.SyncInterval); err != nil {
		return fmt.Errorf("invalid sync interval: %w", err)
	}

	// Validate timeouts can be parsed
	if _, err := time.ParseDuration(config.Server.ReadTimeout); err != nil {
		return fmt.Errorf("invalid read timeout: %w", err)
	}

	if _, err := time.ParseDuration(config.Server.WriteTimeout); err != nil {
		return fmt.Errorf("invalid write timeout: %w", err)
	}

	return nil
}