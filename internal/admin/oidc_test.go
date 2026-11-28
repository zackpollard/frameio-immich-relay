package admin

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOIDCLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	clientID := "relay"
	var issuer string
	var authorization url.Values

	idToken := func(claims map[string]any) string {
		header := encode([]byte(`{"alg":"RS256","kid":"test"}`))
		payload, err := json.Marshal(claims)
		if err != nil {
			panic(err)
		}
		unsigned := header + "." + encode(payload)
		digest := sha256.Sum256([]byte(unsigned))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			panic(err)
		}
		return unsigned + "." + encode(signature)
	}

	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var data any
		switch req.URL.Path {
		case "/.well-known/openid-configuration":
			data = map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			}
		case "/keys":
			data = map[string]any{"keys": []map[string]string{{
				"kid": "test", "kty": "RSA", "alg": "RS256",
				"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
			}}}
		case "/token":
			if err := req.ParseForm(); err != nil {
				http.Error(w, "bad test request", http.StatusBadRequest)
				return
			}
			challenge := sha256.Sum256([]byte(req.FormValue("code_verifier")))
			if encode(challenge[:]) != authorization.Get("code_challenge") ||
				req.FormValue("redirect_uri") != authorization.Get("redirect_uri") {
				http.Error(w, "bad verifier or callback", http.StatusBadRequest)
				return
			}
			code := req.FormValue("code")
			nonce := authorization.Get("nonce")
			if code == "wrong-nonce" {
				nonce = "invalid"
			}
			data = map[string]any{
				"access_token": "mock-access-token", "token_type": "Bearer",
				"id_token": idToken(map[string]any{
					"iss": issuer, "aud": clientID, "sub": "operator", "nonce": nonce,
					"exp": time.Now().Add(time.Minute).Unix(), "email": "operator@example.com",
					"email_verified": code != "unverified-email",
				}),
			}
		default:
			http.NotFound(w, req)
			return
		}
		if err := json.NewEncoder(w).Encode(data); err != nil {
			t.Error(err)
		}
	}))
	defer provider.Close()
	issuer = provider.URL

	server := newTestServer(t, Config{
		OIDC:         OIDCConfig{Issuer: issuer, ClientID: clientID, ClientSecret: "test-secret"},
		PublicOrigin: "https://relay.example.com",
	}, &fakeBackend{status: testStatus()})
	server.oidc.client = provider.Client()
	handler := server.Handler()

	for _, test := range []struct {
		name string
		code string
	}{
		{"valid", "valid"}, {"unverified email", "unverified-email"}, {"wrong nonce", "wrong-nonce"},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := doReq(t, handler, "GET", "/admin/oidc/start?next=/admin/state", nil)
			redirect, err := url.Parse(start.Header().Get("Location"))
			if err != nil || start.Code != http.StatusSeeOther || redirect.Path != "/authorize" {
				t.Fatalf("OIDC start: %d location %q", start.Code, start.Header().Get("Location"))
			}
			authorization = redirect.Query()
			cookies := start.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly ||
				cookies[0].SameSite != http.SameSiteLaxMode || authorization.Get("nonce") == "" ||
				authorization.Get("code_challenge_method") != "S256" {
				t.Fatal("OIDC start omitted required browser and PKCE protections")
			}
			callback := oidcCallback + "?state=" + authorization.Get("state") + "&code=" + test.code
			if result := doReq(t, handler, "GET", callback, nil); result.Code != http.StatusBadRequest {
				t.Fatal("OIDC callback accepted a missing browser state cookie")
			}
			result := doReq(t, handler, "GET", callback, nil, cookies[0])
			if test.code == "valid" {
				if result.Header().Get("Location") != "/admin/state" {
					t.Fatalf("OIDC callback failed: %q", result.Header().Get("Location"))
				}
				var session *http.Cookie
				for _, cookie := range result.Result().Cookies() {
					if cookie.Name == sessionCookie && cookie.Secure {
						session = cookie
					}
				}
				if session == nil {
					t.Fatal("OIDC callback did not issue a secure admin session")
				}
				if got := doReq(t, handler, "GET", "/admin/api/status", nil, session); got.Code != http.StatusOK {
					t.Fatalf("OIDC session did not authorize dashboard API: %d", got.Code)
				}
			} else if !strings.HasPrefix(result.Header().Get("Location"), "/admin/login?error=") {
				t.Fatalf("OIDC callback accepted invalid claims: %q", result.Header().Get("Location"))
			}
			if replay := doReq(t, handler, "GET", callback, nil, cookies[0]); replay.Code != http.StatusBadRequest {
				t.Fatal("OIDC callback accepted a previously used state")
			}
		})
	}
}
