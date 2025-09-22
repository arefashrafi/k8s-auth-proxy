package authentication

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
)

type JWK struct {
	Kid string   `json:"kid"`
	Kty string   `json:"kty"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	Alg string   `json:"alg"`
	Use string   `json:"use"`
	X5c []string `json:"x5c"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func GetKeys(jwksURL string) ([]JWK, error) {
	log.Println("Fetching JWKS from:", jwksURL)
	resp, err := http.Get(jwksURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var jwks JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	if len(jwks.Keys) == 0 {
		return nil, errors.New("no keys found in JWKS")
	}
	log.Println("Fetched", len(jwks.Keys), "keys")
	return jwks.Keys, nil
}

func GetKeyByKid(jwks []JWK, kid string) (*JWK, error) {
	for _, key := range jwks {
		if key.Kid == kid {
			return &key, nil
		}
	}
	return nil, errors.New("key not found")
}
