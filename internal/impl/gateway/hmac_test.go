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
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/redpanda-data/benthos/v4/public/service"

	"github.com/redpanda-data/connect/v4/internal/license"
)

func computeMAC(newHash func() hash.Hash, secret string, body []byte) []byte {
	m := hmac.New(newHash, []byte(secret))
	m.Write(body)
	return m.Sum(nil)
}

func signHex(secret string, body []byte) string {
	return hex.EncodeToString(computeMAC(sha256.New, secret, body))
}

func validHMACConfig() hmacConfig {
	return hmacConfig{
		Secrets:   []string{"0123456789abcdef-secret"},
		Header:    "X-Signature",
		Algorithm: "sha256",
		Encoding:  "hex",
		MaxBody:   "25MiB",
	}
}

func TestHMACVerify(t *testing.T) {
	const secret = "super-secret-value-123"
	body := []byte(`{"hello":"world"}`)

	tampered := append([]byte(nil), body...)
	tampered[2] ^= 0x01

	// Real GitHub format: "sha256=" + hex(HMAC-SHA256(secret, payload)).
	githubSig := "sha256=" + signHex(secret, body)

	tests := []struct {
		name    string
		mod     func(c *hmacConfig)
		body    []byte
		header  string
		wantErr error
	}{
		{
			name:   "valid sha256 hex",
			body:   body,
			header: signHex(secret, body),
		},
		{
			name:   "valid sha1 hex",
			mod:    func(c *hmacConfig) { c.Algorithm = "sha1" },
			body:   body,
			header: hex.EncodeToString(computeMAC(sha1.New, secret, body)),
		},
		{
			name:   "valid sha512 hex",
			mod:    func(c *hmacConfig) { c.Algorithm = "sha512" },
			body:   body,
			header: hex.EncodeToString(computeMAC(sha512.New, secret, body)),
		},
		{
			name:   "valid sha256 base64",
			mod:    func(c *hmacConfig) { c.Encoding = "base64" },
			body:   body,
			header: base64.StdEncoding.EncodeToString(computeMAC(sha256.New, secret, body)),
		},
		{
			name:   "uppercase hex accepted",
			body:   body,
			header: strings.ToUpper(signHex(secret, body)),
		},
		{
			name:   "github style prefix",
			mod:    func(c *hmacConfig) { c.Prefix = "sha256=" },
			body:   body,
			header: githubSig,
		},
		{
			name:    "missing header",
			body:    body,
			header:  "",
			wantErr: errHMACMissingHeader,
		},
		{
			name:    "prefix configured but absent",
			mod:     func(c *hmacConfig) { c.Prefix = "sha256=" },
			body:    body,
			header:  signHex(secret, body),
			wantErr: errHMACBadPrefix,
		},
		{
			name:    "prefix configured but wrong",
			mod:     func(c *hmacConfig) { c.Prefix = "sha256=" },
			body:    body,
			header:  "sha1=" + signHex(secret, body),
			wantErr: errHMACBadPrefix,
		},
		{
			name:    "non hex",
			body:    body,
			header:  "zzzz-not-hex",
			wantErr: errHMACBadEncoding,
		},
		{
			name:    "odd length hex",
			body:    body,
			header:  "abc",
			wantErr: errHMACBadEncoding,
		},
		{
			name:    "bad base64",
			mod:     func(c *hmacConfig) { c.Encoding = "base64" },
			body:    body,
			header:  "!!!not base64!!!",
			wantErr: errHMACBadEncoding,
		},
		{
			name:    "empty after prefix",
			mod:     func(c *hmacConfig) { c.Prefix = "sha256=" },
			body:    body,
			header:  "sha256=",
			wantErr: errHMACBadEncoding,
		},
		{
			name:    "wrong secret",
			body:    body,
			header:  signHex("another-secret-entirely", body),
			wantErr: errHMACMismatch,
		},
		{
			name:    "tampered body",
			body:    tampered,
			header:  signHex(secret, body),
			wantErr: errHMACMismatch,
		},
		{
			name:    "wrong algorithm signature",
			mod:     func(c *hmacConfig) { c.Algorithm = "sha512" },
			body:    body,
			header:  signHex(secret, body),
			wantErr: errHMACMismatch,
		},
		{
			name:   "rotation second secret matches",
			mod:    func(c *hmacConfig) { c.Secrets = []string{"old-unrelated-secret-1", secret} },
			body:   body,
			header: signHex(secret, body),
		},
		{
			name:   "rotation first secret matches",
			mod:    func(c *hmacConfig) { c.Secrets = []string{secret, "new-unrelated-secret-1"} },
			body:   body,
			header: signHex(secret, body),
		},
		{
			name:    "rotation none match",
			mod:     func(c *hmacConfig) { c.Secrets = []string{"aaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb"} },
			body:    body,
			header:  signHex(secret, body),
			wantErr: errHMACMismatch,
		},
		{
			name:   "empty body valid",
			body:   nil,
			header: signHex(secret, nil),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := validHMACConfig()
			conf.Secrets = []string{secret}
			if test.mod != nil {
				test.mod(&conf)
			}
			v, err := newHMACVerifier(conf, nil)
			require.NoError(t, err)

			err = v.verify(test.body, test.header)
			if test.wantErr != nil {
				require.ErrorIs(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestHMACVerifierValidation(t *testing.T) {
	tests := []struct {
		name        string
		mod         func(c *hmacConfig)
		errContains string
	}{
		{name: "valid"},
		{
			name: "short secret accepted",
			mod:  func(c *hmacConfig) { c.Secrets = []string{"short"} },
		},
		{
			name:        "no secrets",
			mod:         func(c *hmacConfig) { c.Secrets = nil },
			errContains: "auth.hmac.secrets",
		},
		{
			name:        "empty secrets list",
			mod:         func(c *hmacConfig) { c.Secrets = []string{} },
			errContains: "auth.hmac.secrets",
		},
		{
			name:        "empty secret string",
			mod:         func(c *hmacConfig) { c.Secrets = []string{"good-secret-123456", ""} },
			errContains: "auth.hmac.secrets[1]",
		},
		{
			name:        "empty header",
			mod:         func(c *hmacConfig) { c.Header = "" },
			errContains: "auth.hmac.header",
		},
		{
			name:        "whitespace header",
			mod:         func(c *hmacConfig) { c.Header = "  \t " },
			errContains: "auth.hmac.header",
		},
		{
			name:        "bad algorithm",
			mod:         func(c *hmacConfig) { c.Algorithm = "md5" },
			errContains: "auth.hmac.algorithm",
		},
		{
			name:        "bad encoding",
			mod:         func(c *hmacConfig) { c.Encoding = "base32" },
			errContains: "auth.hmac.encoding",
		},
		{
			name:        "unparseable max body size",
			mod:         func(c *hmacConfig) { c.MaxBody = "abc" },
			errContains: "auth.hmac.max_body_size",
		},
		{
			name:        "zero max body size",
			mod:         func(c *hmacConfig) { c.MaxBody = "0" },
			errContains: "auth.hmac.max_body_size",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := validHMACConfig()
			if test.mod != nil {
				test.mod(&conf)
			}
			v, err := newHMACVerifier(conf, nil)
			if test.errContains != "" {
				require.ErrorContains(t, err, test.errContains)
				assert.Nil(t, v)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, v)
		})
	}
}

func TestHMACConfigParsing(t *testing.T) {
	tests := []struct {
		name        string
		conf        string
		want        *hmacConfig
		errContains string
	}{
		{
			name: "defaults",
			conf: `
path: /hook
auth:
  hmac:
    secrets: [ "abc" ]
    header: X-Signature
`,
			want: &hmacConfig{
				Secrets:   []string{"abc"},
				Header:    "X-Signature",
				Algorithm: "sha256",
				Encoding:  "hex",
				Prefix:    "",
				MaxBody:   "25MiB",
			},
		},
		{
			name: "all fields",
			conf: `
path: /hook
auth:
  hmac:
    secrets: [ "a", "b" ]
    header: X-Hub-Signature-256
    algorithm: sha512
    encoding: base64
    prefix: "sha512="
    max_body_size: 1MiB
`,
			want: &hmacConfig{
				Secrets:   []string{"a", "b"},
				Header:    "X-Hub-Signature-256",
				Algorithm: "sha512",
				Encoding:  "base64",
				Prefix:    "sha512=",
				MaxBody:   "1MiB",
			},
		},
		{
			name: "no auth leaves hmac nil",
			conf: `
path: /hook
`,
		},
		{
			name:        "missing required header",
			conf:        "path: /hook\nauth:\n  hmac:\n    secrets: [ \"abc\" ]\n",
			errContains: "header",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pConf, err := InputSpec().ParseYAML(test.conf, nil)
			if test.errContains != "" {
				// Required-field errors may surface at parse or extraction time.
				if err == nil {
					_, err = hsiConfigFromParsed(pConf)
				}
				require.ErrorContains(t, err, test.errContains)
				return
			}
			require.NoError(t, err)

			conf, err := hsiConfigFromParsed(pConf)
			require.NoError(t, err)
			if test.want == nil {
				assert.Nil(t, conf.HMAC)
				return
			}
			require.NotNil(t, conf.HMAC)
			assert.Equal(t, *test.want, *conf.HMAC)
		})
	}
}

func TestHMACConfigLinting(t *testing.T) {
	linter := service.NewEnvironment().NewComponentConfigLinter()

	tests := []struct {
		name    string
		conf    string
		wantLen int
	}{
		{
			name: "valid",
			conf: `
gateway:
  auth:
    hmac:
      secrets: [ "abc" ]
      header: X-Sig
      algorithm: sha1
      encoding: base64
`,
		},
		{
			name: "invalid algorithm",
			conf: `
gateway:
  auth:
    hmac:
      secrets: [ "abc" ]
      header: X-Sig
      algorithm: md5
`,
			wantLen: 1,
		},
		{
			name: "invalid encoding",
			conf: `
gateway:
  auth:
    hmac:
      secrets: [ "abc" ]
      header: X-Sig
      encoding: base32
`,
			wantLen: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lints, err := linter.LintInputYAML([]byte(test.conf))
			require.NoError(t, err)
			assert.Len(t, lints, test.wantLen, "%v", lints)
		})
	}
}

func TestHMACWrap(t *testing.T) {
	const secret = "wrap-secret-0123456789"

	bodyOfSize := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }

	tests := []struct {
		name       string
		maxBody    string
		body       []byte
		sign       func(body []byte) string
		wantStatus int
		wantNext   bool
		wantBody   string
	}{
		{
			name:       "valid signature",
			maxBody:    "25MiB",
			body:       []byte(`{"a":1}`),
			sign:       func(b []byte) string { return signHex(secret, b) },
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
		{
			name:       "invalid signature",
			maxBody:    "25MiB",
			body:       []byte(`{"a":1}`),
			sign:       func(b []byte) string { return signHex("wrong-secret-xxxxxxxx", b) },
			wantStatus: http.StatusUnauthorized,
			wantBody:   "invalid signature",
		},
		{
			name:       "missing signature",
			maxBody:    "25MiB",
			body:       []byte(`{"a":1}`),
			sign:       func([]byte) string { return "" },
			wantStatus: http.StatusUnauthorized,
			wantBody:   "invalid signature",
		},
		{
			name:       "body over limit",
			maxBody:    "1KiB",
			body:       bodyOfSize(2048),
			sign:       func(b []byte) string { return signHex(secret, b) },
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "body one byte over limit",
			maxBody:    "1KiB",
			body:       bodyOfSize(1025),
			sign:       func(b []byte) string { return signHex(secret, b) },
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:       "body exactly at limit",
			maxBody:    "1KiB",
			body:       bodyOfSize(1024),
			sign:       func(b []byte) string { return signHex(secret, b) },
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conf := validHMACConfig()
			conf.Secrets = []string{secret}
			conf.MaxBody = test.maxBody
			v, err := newHMACVerifier(conf, nil)
			require.NoError(t, err)

			var (
				nextCalled bool
				gotBody    []byte
			)
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				var rerr error
				gotBody, rerr = io.ReadAll(r.Body)
				assert.NoError(t, rerr)
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(test.body))
			if sig := test.sign(test.body); sig != "" {
				req.Header.Set("X-Signature", sig)
			}
			rec := httptest.NewRecorder()
			v.Wrap(next).ServeHTTP(rec, req)

			assert.Equal(t, test.wantStatus, rec.Code)
			assert.Equal(t, test.wantNext, nextCalled)
			if test.wantNext {
				assert.Equal(t, test.body, gotBody)
			}
			if test.wantBody != "" {
				assert.Equal(t, test.wantBody, strings.TrimSpace(rec.Body.String()))
			}
		})
	}
}

const hmacInputYAML = `
path: /hook
auth:
  hmac:
    secrets: [ "%s" ]
    header: X-Signature
    prefix: "sha256="
`

func newHMACInput(t *testing.T, yaml string, licensed bool) (*Input, *httptest.Server) {
	t.Helper()
	t.Setenv("REDPANDA_CLOUD_GATEWAY_ADDRESS", "0.0.0.0:1234")

	pConf, err := InputSpec().ParseYAML(yaml, nil)
	require.NoError(t, err)

	res := service.MockResources()
	if licensed {
		license.InjectTestService(res)
	}
	in, err := InputFromParsed(pConf, res)
	if !licensed {
		require.ErrorContains(t, err, "license")
		return nil, nil
	}
	require.NoError(t, err)

	m := mux.NewRouter()
	require.NoError(t, in.RegisterCustomMux(m))
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return in, srv
}

// readOne reads a single batch in the background, acks it and returns the
// payloads over a channel.
func readOne(t *testing.T, in *Input) <-chan []string {
	t.Helper()
	ch := make(chan []string, 1)
	go func() {
		ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		batch, aFn, err := in.ReadBatch(ctx)
		if err != nil {
			ch <- nil
			return
		}
		var out []string
		for _, m := range batch {
			b, err := m.AsBytes()
			if err != nil {
				ch <- nil
				return
			}
			out = append(out, string(b))
		}
		_ = aFn(ctx, nil)
		ch <- out
	}()
	return ch
}

func TestHMACInputEndToEnd(t *testing.T) {
	const secret = "e2e-secret-0123456789"
	in, srv := newHMACInput(t, fmt.Sprintf(hmacInputYAML, secret), true)

	t.Run("valid signature delivers message", func(t *testing.T) {
		body := []byte(`{"event":"push","n":1}`)
		got := readOne(t, in)

		req, err := http.NewRequest(http.MethodPost, srv.URL+"/hook", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("X-Signature", "sha256="+signHex(secret, body))
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusOK, res.StatusCode)

		select {
		case msgs := <-got:
			assert.Equal(t, []string{string(body)}, msgs)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for message")
		}
	})

	t.Run("bad signature rejected and nothing delivered", func(t *testing.T) {
		body := []byte(`{"event":"push","n":2}`)

		req, err := http.NewRequest(http.MethodPost, srv.URL+"/hook", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("X-Signature", "sha256="+signHex("some-other-secret-xyz", body))
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		resBody, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Equal(t, "invalid signature", strings.TrimSpace(string(resBody)))

		ctx, done := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer done()
		_, _, err = in.ReadBatch(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("multipart signed body yields batch", func(t *testing.T) {
		hdr, body := mustMultipart(t, []string{"part one", "part two", "part three"})
		got := readOne(t, in)

		req, err := http.NewRequest(http.MethodPost, srv.URL+"/hook", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", hdr)
		req.Header.Set("X-Signature", "sha256="+signHex(secret, body))
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusOK, res.StatusCode)

		select {
		case msgs := <-got:
			assert.Equal(t, []string{"part one", "part two", "part three"}, msgs)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for batch")
		}
	})
}

func TestHMACInputReplacesJWT(t *testing.T) {
	const secret = "jwt-replace-secret-0123"
	// Dummy values: the issuer is unreachable, so construction would fail if
	// the JWT middleware (and its JWKS fetch) were still being built.
	t.Setenv("REDPANDA_CLOUD_GATEWAY_JWT_ISSUER_URL", "https://127.0.0.1:1/issuer")
	t.Setenv("REDPANDA_CLOUD_GATEWAY_JWT_AUDIENCE", "dummy-audience")
	t.Setenv("REDPANDA_CLOUD_GATEWAY_JWT_ORGANIZATION_ID", "dummy-org")

	in, srv := newHMACInput(t, fmt.Sprintf(hmacInputYAML, secret), true)

	body := []byte(`{"signed":true}`)
	got := readOne(t, in)

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/hook", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("X-Signature", "sha256="+signHex(secret, body))
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)

	select {
	case msgs := <-got:
		assert.Equal(t, []string{string(body)}, msgs)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for message")
	}
}

func TestHMACInputRequiresLicense(t *testing.T) {
	newHMACInput(t, fmt.Sprintf(hmacInputYAML, "unlicensed-secret-0123"), false)
}

func mustMultipart(t *testing.T, parts []string) (contentType string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, p := range parts {
		pw, err := w.CreatePart(map[string][]string{"Content-Type": {"application/octet-stream"}})
		require.NoError(t, err)
		_, err = pw.Write([]byte(p))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return w.FormDataContentType(), buf.Bytes()
}
