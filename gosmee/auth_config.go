package gosmee

import (
	"encoding/json"
	"os"
)

type AuthConfig struct {
	Internal InternalConfig `json:"internal"`
	OIDC     OIDCConfig     `json:"oidc"`
}

type InternalConfig struct {
	Enabled bool           `json:"enabled"`
	Users   []InternalUser `json:"users"`
}

type InternalUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

type OIDCConfig struct {
	Enabled   bool            `json:"enabled"`
	Providers []OIDCProvider  `json:"providers"`
}

type OIDCProvider struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	IssuerURL    string   `json:"issuer_url"`
	Scopes       []string `json:"scopes"`
}

func LoadAuthConfig(path string) (*AuthConfig, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg AuthConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}