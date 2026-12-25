package endpoint

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/wingfeng/idx-oauth2/conf"
)

func TestAppendState(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		state    string
		expected string
	}{
		{"empty url", "", "abc", ""},
		{"empty state", "http://localhost:5666/", "", "http://localhost:5666/"},
		{"no query", "http://localhost:5666/", "abc", "http://localhost:5666/?state=abc"},
		{"with query", "http://localhost:5666/?a=1", "abc", "http://localhost:5666/?a=1&state=abc"},
		{"with fragment", "http://localhost:5666/#/home", "abc", "http://localhost:5666/?state=abc#/home"},
		{"state escaped", "http://localhost:5666/", "a b&c", "http://localhost:5666/?state=a+b%26c"},
	}
	for _, c := range cases {
		actual, err := appendState(c.url, c.state)
		if err != nil {
			t.Fatalf("%s: unexpected error %v", c.name, err)
		}
		if actual != c.expected {
			t.Errorf("%s: expected %s, got %s", c.name, c.expected, actual)
		}
	}
}

func TestIdTokenAudience(t *testing.T) {
	cases := []struct {
		name     string
		claims   jwt.MapClaims
		expected string
		hasError bool
	}{
		{"string", jwt.MapClaims{"aud": "code_client"}, "code_client", false},
		{"array", jwt.MapClaims{"aud": []interface{}{"code_client"}}, "code_client", false},
		{"missing", jwt.MapClaims{}, "", true},
		{"empty array", jwt.MapClaims{"aud": []interface{}{}}, "", true},
	}
	for _, c := range cases {
		actual, err := idTokenAudience(c.claims)
		if c.hasError != (err != nil) {
			t.Fatalf("%s: unexpected error state %v", c.name, err)
		}
		if actual != c.expected {
			t.Errorf("%s: expected %s, got %s", c.name, c.expected, actual)
		}
	}
}

func TestParseIdTokenHint(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key failed: %v", err)
	}
	key := conf.NewRSAJWTKey(&privateKey.PublicKey)
	key.Kid = "test-kid"
	ctrl := &EndSessionController{
		Config: &conf.Config{Scheme: "http", TenantPath: "idx"},
		JWKS:   &conf.JWKS{Keys: []interface{}{key}},
	}
	ctx := testGinContext()
	issuer := getIssuer(ctx, ctrl.Config)

	sign := func(claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "test-kid"
		raw, err := token.SignedString(privateKey)
		if err != nil {
			t.Fatalf("sign token failed: %v", err)
		}
		return raw
	}

	valid := jwt.MapClaims{
		"iss": issuer,
		"aud": "code_client",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	if _, err := ctrl.parseIdTokenHint(ctx, sign(valid)); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}

	//过期的 id_token_hint 仍可用于登出
	expired := jwt.MapClaims{
		"iss": issuer,
		"aud": "code_client",
		"exp": time.Now().Add(-time.Hour).Unix(),
	}
	if _, err := ctrl.parseIdTokenHint(ctx, sign(expired)); err != nil {
		t.Fatalf("expired token should be accepted: %v", err)
	}

	otherIssuer := jwt.MapClaims{
		"iss": "http://other/idx/",
		"aud": "code_client",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	if _, err := ctrl.parseIdTokenHint(ctx, sign(otherIssuer)); err == nil {
		t.Fatal("token with another issuer should be rejected")
	}

	//使用其它密钥签名的 token 必须被拒绝
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key failed: %v", err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, valid)
	token.Header["kid"] = "test-kid"
	raw, err := token.SignedString(otherKey)
	if err != nil {
		t.Fatalf("sign token failed: %v", err)
	}
	if _, err := ctrl.parseIdTokenHint(ctx, raw); err == nil {
		t.Fatal("token signed by another key should be rejected")
	}
}

func testGinContext() *gin.Context {
	gin.SetMode(gin.TestMode)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("GET", "http://localhost:9097/idx/oauth2/logout", nil)
	return ctx
}
