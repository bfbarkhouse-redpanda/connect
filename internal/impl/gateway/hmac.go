// Copyright 2026 Redpanda Data, Inc.
//
// Licensed as a Redpanda Enterprise file under the Redpanda Community
// License (the "License"); you may not use this file except in compliance with
// the License. You may obtain a copy of the License at
//
// https://github.com/redpanda-data/connect/blob/main/licenses/rcl.md

package gateway

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/dustin/go-humanize"

	"github.com/redpanda-data/benthos/v4/public/service"
)

const (
	hsiFieldAuth               = "auth"
	hsiFieldAuthHMAC           = "hmac"
	hsiFieldHMACSecrets        = "secrets"
	hsiFieldHMACHeader         = "header"
	hsiFieldHMACAlgorithm      = "algorithm"
	hsiFieldHMACEncoding       = "encoding"
	hsiFieldHMACPrefix         = "prefix"
	hsiFieldHMACMaxBodySize    = "max_body_size"
	hmacDefaultMaxBodySize     = "25MiB"
	hmacAlgorithmSHA1          = "sha1"
	hmacAlgorithmSHA256        = "sha256"
	hmacAlgorithmSHA512        = "sha512"
	hmacEncodingHex            = "hex"
	hmacEncodingBase64         = "base64"
	hmacRecommendedSecretBytes = 16
	hmacInvalidSignatureBody   = "invalid signature"
)

// Reasons a signature can fail verification. These are logged but never
// returned to the client.
var (
	errHMACMissingHeader = errors.New("signature header missing")
	errHMACBadPrefix     = errors.New("signature header does not have the expected prefix")
	errHMACBadEncoding   = errors.New("signature header value could not be decoded")
	errHMACMismatch      = errors.New("signature does not match any configured secret")
)

// hmacConfig describes how inbound request signatures are verified.
type hmacConfig struct {
	Secrets   []string
	Header    string
	Algorithm string
	Encoding  string
	Prefix    string
	MaxBody   string
}

func hmacConfigFromParsed(pConf *service.ParsedConfig) (conf hmacConfig, err error) {
	if conf.Secrets, err = pConf.FieldStringList(hsiFieldHMACSecrets); err != nil {
		return
	}
	if conf.Header, err = pConf.FieldString(hsiFieldHMACHeader); err != nil {
		return
	}
	if conf.Algorithm, err = pConf.FieldString(hsiFieldHMACAlgorithm); err != nil {
		return
	}
	if conf.Encoding, err = pConf.FieldString(hsiFieldHMACEncoding); err != nil {
		return
	}
	if conf.Prefix, err = pConf.FieldString(hsiFieldHMACPrefix); err != nil {
		return
	}
	if conf.MaxBody, err = pConf.FieldString(hsiFieldHMACMaxBodySize); err != nil {
		return
	}
	return
}

func hmacHashConstructor(algorithm string) (func() hash.Hash, error) {
	switch algorithm {
	case hmacAlgorithmSHA1:
		return sha1.New, nil
	case hmacAlgorithmSHA256:
		return sha256.New, nil
	case hmacAlgorithmSHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q, expected one of %s, %s or %s",
			algorithm, hmacAlgorithmSHA1, hmacAlgorithmSHA256, hmacAlgorithmSHA512)
	}
}

// hmacVerifier verifies HMAC signatures of request bodies against one or more
// shared secrets. Multiple secrets exist so that a secret can be rotated
// without rejecting in-flight senders still using the previous one.
type hmacVerifier struct {
	secrets  [][]byte
	header   string
	prefix   string
	encoding string
	newHash  func() hash.Hash
	maxBody  int64
	log      *service.Logger
}

// newHMACVerifier validates the config and builds a verifier. The logger may
// be nil.
func newHMACVerifier(conf hmacConfig, log *service.Logger) (*hmacVerifier, error) {
	if len(conf.Secrets) == 0 {
		return nil, fmt.Errorf("%s.%s.%s must contain at least one secret",
			hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACSecrets)
	}
	if strings.TrimSpace(conf.Header) == "" {
		return nil, fmt.Errorf("%s.%s.%s must not be empty",
			hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACHeader)
	}
	newHash, err := hmacHashConstructor(conf.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("%s.%s.%s: %w", hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACAlgorithm, err)
	}
	if conf.Encoding != hmacEncodingHex && conf.Encoding != hmacEncodingBase64 {
		return nil, fmt.Errorf("%s.%s.%s: unsupported encoding %q, expected %s or %s",
			hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACEncoding, conf.Encoding, hmacEncodingHex, hmacEncodingBase64)
	}

	maxBody, err := humanize.ParseBytes(conf.MaxBody)
	if err != nil {
		return nil, fmt.Errorf("%s.%s.%s: parsing byte size %q: %w",
			hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACMaxBodySize, conf.MaxBody, err)
	}
	if maxBody == 0 || maxBody > math.MaxInt64 {
		return nil, fmt.Errorf("%s.%s.%s must be greater than zero and fit in 63 bits, got %q",
			hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACMaxBodySize, conf.MaxBody)
	}

	v := &hmacVerifier{
		maxBody:  int64(maxBody),
		header:   conf.Header,
		prefix:   conf.Prefix,
		encoding: conf.Encoding,
		newHash:  newHash,
		log:      log,
	}
	for i, s := range conf.Secrets {
		if s == "" {
			return nil, fmt.Errorf("%s.%s.%s[%d] must not be empty",
				hsiFieldAuth, hsiFieldAuthHMAC, hsiFieldHMACSecrets, i)
		}
		if len(s) < hmacRecommendedSecretBytes && log != nil {
			log.Warnf("HMAC secret at index %d is shorter than %d bytes, use a longer random secret if the sender allows it",
				i, hmacRecommendedSecretBytes)
		}
		v.secrets = append(v.secrets, []byte(s))
	}
	return v, nil
}

// decodeSignature extracts the raw MAC bytes from a header value.
func (v *hmacVerifier) decodeSignature(headerValue string) ([]byte, error) {
	if headerValue == "" {
		return nil, errHMACMissingHeader
	}
	value := headerValue
	if v.prefix != "" {
		var found bool
		if value, found = strings.CutPrefix(value, v.prefix); !found {
			return nil, errHMACBadPrefix
		}
	}
	value = strings.TrimSpace(value)

	var (
		sig []byte
		err error
	)
	if v.encoding == hmacEncodingBase64 {
		sig, err = base64.StdEncoding.DecodeString(value)
	} else {
		sig, err = hex.DecodeString(value)
	}
	if err != nil || len(sig) == 0 {
		return nil, errHMACBadEncoding
	}
	return sig, nil
}

// verify checks the signature header value against the raw body, returning nil
// when any configured secret produces a matching MAC. All secrets are always
// evaluated so timing does not reveal which one matched.
func (v *hmacVerifier) verify(body []byte, headerValue string) error {
	sig, err := v.decodeSignature(headerValue)
	if err != nil {
		return err
	}
	var matched bool
	for _, secret := range v.secrets {
		mac := hmac.New(v.newHash, secret)
		mac.Write(body)
		if hmac.Equal(sig, mac.Sum(nil)) {
			matched = true
		}
	}
	if !matched {
		return errHMACMismatch
	}
	return nil
}

// Wrap returns a handler that rejects requests with an invalid signature with
// a 401 and otherwise passes them on with the body restored.
func (v *hmacVerifier) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, v.maxBody))
		_ = r.Body.Close()
		if err != nil {
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				if v.log != nil {
					v.log.With("path", r.URL.Path, "limit", v.maxBody).Warn("Rejected request exceeding HMAC max body size")
				}
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			if v.log != nil {
				v.log.With("error", err).Warn("Failed to read request body for HMAC verification")
			}
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}

		if err := v.verify(body, r.Header.Get(v.header)); err != nil {
			if v.log != nil {
				v.log.With("reason", err.Error(), "path", r.URL.Path).Warn("Rejected request with invalid HMAC signature")
			}
			http.Error(w, hmacInvalidSignatureBody, http.StatusUnauthorized)
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

func hmacFieldSpec() *service.ConfigField {
	return service.NewObjectField(hsiFieldAuth,
		service.NewObjectField(hsiFieldAuthHMAC,
			service.NewStringListField(hsiFieldHMACSecrets).
				Description("One or more shared secrets used to compute the HMAC of the request body. A request is accepted if its signature matches any of the secrets, which allows rotating a secret without downtime. Use a random secret of at least 16 bytes.").
				ShortDescription("Shared secrets used to verify request signatures. Any one of them may match.").
				Secret().
				Examples([]any{"${secrets.WEBHOOK_HMAC_SECRET}"}),
			service.NewStringField(hsiFieldHMACHeader).
				Description("The name of the request header that carries the signature.").
				ShortDescription("The request header carrying the signature.").
				Examples("X-Signature", "X-Hub-Signature-256"),
			service.NewStringEnumField(hsiFieldHMACAlgorithm, hmacAlgorithmSHA1, hmacAlgorithmSHA256, hmacAlgorithmSHA512).
				Description("The hash algorithm used by the sender to compute the HMAC.").
				ShortDescription("The HMAC hash algorithm.").
				Default(hmacAlgorithmSHA256),
			service.NewStringEnumField(hsiFieldHMACEncoding, hmacEncodingHex, hmacEncodingBase64).
				Description("How the signature in the header is encoded. Hex values are matched case-insensitively and base64 uses the standard alphabet with padding.").
				ShortDescription("The signature encoding in the header value.").
				Default(hmacEncodingHex),
			service.NewStringField(hsiFieldHMACPrefix).
				Description("An optional prefix that the sender puts in front of the signature, which is removed before decoding. Requests whose header value does not start with the prefix are rejected.").
				ShortDescription("An optional prefix removed from the header value before decoding.").
				Examples("sha256=").
				Default(""),
			service.NewStringField(hsiFieldHMACMaxBodySize).
				Description("The maximum request body size, such as `1MiB` or `25MiB`. The limit is applied before the signature is verified, so unauthenticated callers cannot make the gateway buffer large bodies. Larger requests are rejected with a `413` response.").
				ShortDescription("The maximum request body size, enforced before signature verification.").
				Examples("1MiB", "25MiB").
				Default(hmacDefaultMaxBodySize),
		).
			Description("Enables HMAC signature verification of the raw request body. When set, Redpanda Cloud JWT authentication and the authorization policy are disabled for this input.").
			ShortDescription("Verify request signatures using a shared secret instead of a Redpanda Cloud token.").
			Optional(),
	).
		Description("Authentication options for incoming requests.").
		ShortDescription("Authentication options for incoming requests.").
		Version("4.124.0").
		Advanced().
		Optional()
}
