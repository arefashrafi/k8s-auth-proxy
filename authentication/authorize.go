package authentication

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/gbrlsnchs/jwt/v3"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

var hs jwt.Algorithm

func Authorize(request *http.Request) (bool, error) {
	jwksURI := os.Getenv("JWKS_URI")

	// Check if Authorization header is available
	header := request.Header.Get("Authorization")
	if header == "" {
		return false, errors.New("no access token found")
	}

	headerParts := strings.Split(header, " ")
	jwtToken := headerParts[1]
	jwtHeader, _ := getTokenAttributes(jwtToken)
	if hs == nil {
		jwks, _ := GetKeys(jwksURI)
		jwk, _ := GetKeyByKid(jwks, jwtHeader.KeyID)
		setAlgorith(jwk)
	}
	var pl jwt.Payload

	//Validating the alg field in header
	if _, err := jwt.Verify([]byte(jwtToken), hs, &pl, jwt.ValidateHeader); err != nil {
		return false, err
	}

	//Verifies JWT signature
	if _, err := jwt.Verify([]byte(jwtToken), hs, &pl); err != nil {
		return false, err
	}

	aud := pl.Audience
	iss := pl.Issuer
	now := time.Now()

	nbfValidator := jwt.NotBeforeValidator(now)
	expValidator := jwt.ExpirationTimeValidator(now)
	issValidator := jwt.IssuerValidator(iss)
	audValidator := jwt.AudienceValidator(aud)

	validatePayload := jwt.ValidatePayload(&pl, nbfValidator, expValidator, issValidator, audValidator)

	//Validate nbf, exp, iss and aud
	if _, err := jwt.Verify([]byte(jwtToken), hs, &pl, validatePayload); err != nil {
		return false, err
	}

	return true, nil
}

func decodeBase64BigInt(s string) *big.Int {
	buffer, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(s)
	if err != nil {
		log.Fatalf("failed to decode base64: %v", err)
	}

	return big.NewInt(0).SetBytes(buffer)
}
func setAlgorith(jwk *JWK) {
	N := decodeBase64BigInt(jwk.N)
	E := int(decodeBase64BigInt(jwk.E).Int64())

	key := &rsa.PublicKey{
		N: N,
		E: E,
	}
	hs = jwt.NewRS256(jwt.RSAPublicKey(key))
}

func getTokenAttributes(jwtToken string) (jwt.Header, jwt.Payload) {
	tokenParts := strings.Split(jwtToken, ".")
	payload, err := base64.RawURLEncoding.DecodeString(tokenParts[1])
	header, err := base64.RawURLEncoding.DecodeString(tokenParts[0])
	var rawPayload jwt.Payload
	var rawHeader jwt.Header

	err = json.Unmarshal([]byte(payload), &rawPayload)
	if err != nil {
		log.Println("Error parsing payload: ", err.Error())
	}
	err = json.Unmarshal([]byte(header), &rawHeader)
	if err != nil {
		log.Println("Error parsing header: ", err.Error())
	}
	return rawHeader, rawPayload
}
