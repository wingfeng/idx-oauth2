package repocache

import (
	"errors"
	"testing"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
)

type stubClientRepository struct {
	client model.IClient
	err    error
	calls  int
}

func (s *stubClientRepository) GetClientByClientID(id string) (model.IClient, error) {
	s.calls++
	return s.client, s.err
}

func TestClientRepositoryCachesHit(t *testing.T) {
	inner := &stubClientRepository{client: &model.Client{ClientId: "c1"}}
	clientRepo := New(cache.NewMemory(10), "test:", TTL{}).Client(inner)
	for i := 0; i < 3; i++ {
		client, err := clientRepo.GetClientByClientID("c1")
		if err != nil || client == nil {
			t.Fatalf("unexpected result %v %v", client, err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("expect 1 repository call, got %d", inner.calls)
	}
}

func TestClientRepositoryDoesNotCacheError(t *testing.T) {
	inner := &stubClientRepository{err: errors.New("client not found")}
	clientRepo := New(cache.NewMemory(10), "test:", TTL{}).Client(inner)
	for i := 0; i < 2; i++ {
		if _, err := clientRepo.GetClientByClientID("c1"); err == nil {
			t.Fatal("expect error from repository")
		}
	}
	if inner.calls != 2 {
		t.Fatalf("expect 2 repository calls, got %d", inner.calls)
	}
}

type stubAuthorizationRepository struct {
	authorization *model.Authorization
	lookups       int
}

func (s *stubAuthorizationRepository) Save(authorization *model.Authorization) {
	s.authorization = authorization
}
func (s *stubAuthorizationRepository) Remove(authorization *model.Authorization) {
	s.authorization = nil
}
func (s *stubAuthorizationRepository) GetAuthorizationByAccessToken(token string) *model.Authorization {
	s.lookups++
	return s.authorization
}
func (s *stubAuthorizationRepository) GetAuthorizationByCode(code string) *model.Authorization {
	s.lookups++
	return s.authorization
}
func (s *stubAuthorizationRepository) GetAuthorizationByRefreshToken(token string) *model.Authorization {
	s.lookups++
	return s.authorization
}
func (s *stubAuthorizationRepository) GetAuthorizationByDeviceCode(deviceCode string) *model.Authorization {
	s.lookups++
	return s.authorization
}
func (s *stubAuthorizationRepository) GetAuthorizationByUserCode(userCode string) *model.Authorization {
	s.lookups++
	return s.authorization
}

func newAuthorization() *model.Authorization {
	return &model.Authorization{
		Id:                    "auth1",
		Code:                  "code1",
		AccessToken:           "at1",
		RefreshToken:          "rt1",
		ExpiresAt:             time.Now().Add(time.Hour).Unix(),
		RefreshTokenExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
	}
}

func TestAuthorizationRepositoryCachesLookups(t *testing.T) {
	inner := &stubAuthorizationRepository{authorization: newAuthorization()}
	authRepo := New(cache.NewMemory(16), "test:", TTL{}).Authorization(inner)
	for i := 0; i < 3; i++ {
		if auth := authRepo.GetAuthorizationByAccessToken("at1"); auth == nil {
			t.Fatal("expect authorization by access token")
		}
		if auth := authRepo.GetAuthorizationByCode("code1"); auth == nil {
			t.Fatal("expect authorization by code")
		}
	}
	if inner.lookups != 1 {
		t.Fatalf("expect first load to cache all lookup keys, got %d repository calls", inner.lookups)
	}
}

func TestAuthorizationRepositoryReturnsCopy(t *testing.T) {
	inner := &stubAuthorizationRepository{authorization: newAuthorization()}
	authRepo := New(cache.NewMemory(16), "test:", TTL{}).Authorization(inner)
	first := authRepo.GetAuthorizationByAccessToken("at1")
	first.AccessToken = "changed"
	second := authRepo.GetAuthorizationByAccessToken("at1")
	if second.AccessToken != "at1" {
		t.Fatalf("cached authorization polluted, got %s", second.AccessToken)
	}
}

func TestAuthorizationRepositoryWriteThrough(t *testing.T) {
	inner := &stubAuthorizationRepository{authorization: newAuthorization()}
	authRepo := New(cache.NewMemory(16), "test:", TTL{}).Authorization(inner)
	auth := authRepo.GetAuthorizationByAccessToken("at1")
	auth.AccessToken = "at2"
	authRepo.Save(auth)
	if result := authRepo.GetAuthorizationByAccessToken("at2"); result == nil || result.AccessToken != "at2" {
		t.Fatalf("expect write-through to refresh cache, got %v", result)
	}
	if inner.lookups != 1 {
		t.Fatalf("expect write-through to avoid repository call, got %d", inner.lookups)
	}
}

func TestAuthorizationRepositoryRemoveInvalidates(t *testing.T) {
	inner := &stubAuthorizationRepository{authorization: newAuthorization()}
	authRepo := New(cache.NewMemory(16), "test:", TTL{}).Authorization(inner)
	authRepo.GetAuthorizationByAccessToken("at1")
	authRepo.Remove(inner.authorization)
	if auth := authRepo.GetAuthorizationByAccessToken("at1"); auth != nil {
		t.Fatal("expect authorization to be removed from cache")
	}
	if inner.lookups != 2 {
		t.Fatalf("expect fallback to repository after remove, got %d", inner.lookups)
	}
}

func TestAuthorizationRepositorySkipsExpired(t *testing.T) {
	auth := newAuthorization()
	auth.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	inner := &stubAuthorizationRepository{authorization: auth}
	authRepo := New(cache.NewMemory(16), "test:", TTL{}).Authorization(inner)
	authRepo.GetAuthorizationByAccessToken("at1")
	authRepo.GetAuthorizationByAccessToken("at1")
	if inner.lookups != 2 {
		t.Fatalf("expect expired authorization not to be cached, got %d calls", inner.lookups)
	}
}

func TestAuthorizationKeysBoundedByExpiry(t *testing.T) {
	auth := newAuthorization()
	auth.ExpiresAt = time.Now().Add(2 * time.Second).Unix()
	store := New(cache.NewMemory(16), "test:", TTL{Authorization: time.Hour})
	cached := store.Authorization(&stubAuthorizationRepository{}).(*cachedAuthorizationRepository)
	keys := cached.keysWithExpiry(auth)
	if len(keys) != 3 {
		t.Fatalf("expect 3 cache keys, got %d", len(keys))
	}
	accessKey := "test:auth:" + tokenKey("at1")
	if !keys[accessKey].Equal(time.Unix(auth.ExpiresAt, 0)) {
		t.Fatalf("expect access token key bounded by authorization expiry, got %s", keys[accessKey])
	}
	refreshKey := "test:auth:" + tokenKey("rt1")
	if !keys[refreshKey].Equal(time.Unix(auth.RefreshTokenExpiresAt, 0)) {
		t.Fatalf("expect refresh token key bounded by refresh expiry, got %s", keys[refreshKey])
	}
}

type stubConsentRepository struct {
	scopes []string
	err    error
	gets   int
	saves  int
}

func (s *stubConsentRepository) GetConsents(clientId string, principal string) ([]string, error) {
	s.gets++
	return s.scopes, s.err
}
func (s *stubConsentRepository) SaveConsents(clientId string, principal string, scopes []string) error {
	s.saves++
	s.scopes = scopes
	return s.err
}
func (s *stubConsentRepository) RemoveConsents(clientId string, principal string) error {
	s.scopes = nil
	return s.err
}

func TestConsentRepositoryCachesAndInvalidates(t *testing.T) {
	inner := &stubConsentRepository{scopes: []string{"openid"}}
	consentRepo := New(cache.NewMemory(16), "test:", TTL{}).Consent(inner)
	if scopes, _ := consentRepo.GetConsents("c1", "u1"); len(scopes) != 1 {
		t.Fatalf("expect cached scopes, got %v", scopes)
	}
	if scopes, _ := consentRepo.GetConsents("c1", "u1"); len(scopes) != 1 {
		t.Fatalf("expect cached scopes, got %v", scopes)
	}
	if inner.gets != 1 {
		t.Fatalf("expect 1 repository call, got %d", inner.gets)
	}
	if err := consentRepo.SaveConsents("c1", "u1", []string{"openid", "email"}); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if scopes, _ := consentRepo.GetConsents("c1", "u1"); len(scopes) != 2 {
		t.Fatalf("expect saved scopes from cache, got %v", scopes)
	}
	if inner.gets != 1 {
		t.Fatalf("expect save to refresh cache, got %d repository calls", inner.gets)
	}
	if err := consentRepo.RemoveConsents("c1", "u1"); err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if scopes, _ := consentRepo.GetConsents("c1", "u1"); len(scopes) != 0 {
		t.Fatalf("expect cache invalidation after remove, got %v", scopes)
	}
	if inner.gets != 2 {
		t.Fatalf("expect fallback to repository after remove, got %d", inner.gets)
	}
}

type stubUserRepository struct {
	user   model.IUser
	hash   string
	err    error
	byID   int
	byName int
	byPwd  int
}

func (s *stubUserRepository) GetUser(userId string) (model.IUser, error) {
	s.byID++
	return s.user, s.err
}
func (s *stubUserRepository) GetUserByName(userName string) (model.IUser, error) {
	s.byName++
	return s.user, s.err
}
func (s *stubUserRepository) GetUserPasswordHash(userName string) (string, error) {
	s.byPwd++
	return s.hash, s.err
}

func TestUserRepositoryCachesLookups(t *testing.T) {
	inner := &stubUserRepository{user: &model.User{Id: "u1", UserName: "user1"}, hash: "hash"}
	userRepo := New(cache.NewMemory(16), "test:", TTL{}).User(inner)
	for i := 0; i < 2; i++ {
		if user, err := userRepo.GetUserByName("user1"); err != nil || user == nil {
			t.Fatalf("unexpected result %v %v", user, err)
		}
		if hash, err := userRepo.GetUserPasswordHash("user1"); err != nil || hash != "hash" {
			t.Fatalf("unexpected hash %s %v", hash, err)
		}
	}
	if inner.byName != 1 || inner.byPwd != 1 {
		t.Fatalf("expect cached user lookups, got name=%d pwd=%d", inner.byName, inner.byPwd)
	}
}

func TestUserRepositoryDoesNotCacheEmptyPasswordHash(t *testing.T) {
	inner := &stubUserRepository{}
	userRepo := New(cache.NewMemory(16), "test:", TTL{}).User(inner)
	userRepo.GetUserPasswordHash("user1")
	userRepo.GetUserPasswordHash("user1")
	if inner.byPwd != 2 {
		t.Fatalf("expect empty hash not to be cached, got %d calls", inner.byPwd)
	}
}

func TestInvalidateUserClearsAllUserKeys(t *testing.T) {
	inner := &stubUserRepository{user: &model.User{}, hash: "hash"}
	store := New(cache.NewMemory(16), "test:", TTL{})
	userRepo := store.User(inner)

	userRepo.GetUser("u1")
	userRepo.GetUserByName("User1")
	userRepo.GetUserPasswordHash("user1")
	if inner.byID != 1 || inner.byName != 1 || inner.byPwd != 1 {
		t.Fatalf("expect initial lookups, got id=%d name=%d pwd=%d", inner.byID, inner.byName, inner.byPwd)
	}

	store.InvalidateUser("u1", "USER1")

	userRepo.GetUser("u1")
	userRepo.GetUserByName("user1")
	userRepo.GetUserPasswordHash("user1")
	if inner.byID != 2 || inner.byName != 2 || inner.byPwd != 2 {
		t.Fatalf("expect lookups after invalidation, got id=%d name=%d pwd=%d", inner.byID, inner.byName, inner.byPwd)
	}
}
