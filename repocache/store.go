package repocache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

// DefaultTTL 是未显式配置时的缓存存活时间。
const DefaultTTL = 5 * time.Minute

// TTL 定义各类数据在缓存中的最长存活时间，零值或负值使用 DefaultTTL。
type TTL struct {
	Client        time.Duration
	User          time.Duration
	Consent       time.Duration
	Authorization time.Duration
}

// Store 为一组仓储接口提供缓存装饰器。
type Store struct {
	cache     cache.Cache
	prefix    string
	ttl       TTL
	newClient func() model.IClient
	newUser   func() model.IUser
}

// Option 定制 Store 的序列化行为。
type Option func(*Store)

// WithClientType 指定客户端反序列化时使用的具体类型。
// 仓储实现返回自定义 IClient 类型（含扩展字段）时必须设置，否则会退化为 model.Client。
func WithClientType(newClient func() model.IClient) Option {
	return func(s *Store) {
		s.newClient = newClient
	}
}

// WithUserType 指定用户反序列化时使用的具体类型。
func WithUserType(newUser func() model.IUser) Option {
	return func(s *Store) {
		s.newUser = newUser
	}
}

// New 创建装饰器工厂。prefix 用于隔离不同租户的键空间，建议形如 "oauth2:<tenant>:"。
func New(c cache.Cache, prefix string, ttl TTL, opts ...Option) *Store {
	s := &Store{
		cache:     c,
		prefix:    prefix,
		ttl:       ttl.withDefaults(),
		newClient: func() model.IClient { return &model.Client{} },
		newUser:   func() model.IUser { return &model.User{} },
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (t TTL) withDefaults() TTL {
	if t.Client <= 0 {
		t.Client = DefaultTTL
	}
	if t.User <= 0 {
		t.User = DefaultTTL
	}
	if t.Consent <= 0 {
		t.Consent = DefaultTTL
	}
	if t.Authorization <= 0 {
		t.Authorization = DefaultTTL
	}
	return t
}

// Client 返回带缓存的客户端仓储。
func (s *Store) Client(inner repo.ClientRepository) repo.ClientRepository {
	return &cachedClientRepository{inner: inner, cache: s.cache, prefix: s.prefix + "client:", ttl: s.ttl.Client, newClient: s.newClient}
}

// Authorization 返回带缓存的授权仓储，写操作写透、删除操作同步失效。
func (s *Store) Authorization(inner repo.AuthorizationRepository) repo.AuthorizationRepository {
	return &cachedAuthorizationRepository{inner: inner, cache: s.cache, prefix: s.prefix + "auth:", ttl: s.ttl.Authorization}
}

// Consent 返回带缓存的同意仓储。
func (s *Store) Consent(inner repo.ConsentRepository) repo.ConsentRepository {
	return &cachedConsentRepository{inner: inner, cache: s.cache, prefix: s.prefix + "consent:", ttl: s.ttl.Consent}
}

// User 返回带缓存的用户仓储。
func (s *Store) User(inner repo.UserRepository) repo.UserRepository {
	return &cachedUserRepository{inner: inner, cache: s.cache, prefix: s.prefix + "user:", ttl: s.ttl.User, newUser: s.newUser}
}

// InvalidateUser 删除指定用户的缓存条目，用户资料或密码变更后调用。
// userID 或 userName 为空时跳过对应的键。
func (s *Store) InvalidateUser(userID, userName string) {
	keys := make([]string, 0, 3)
	if userID != "" {
		keys = append(keys, s.prefix+"user:id:"+userID)
	}
	if userName != "" {
		name := strings.ToLower(userName)
		keys = append(keys, s.prefix+"user:name:"+name, s.prefix+"user:pwd:"+name)
	}
	if len(keys) > 0 {
		s.cache.Delete(keys...)
	}
}

// tokenKey 对令牌类取值做定长哈希，避免超长键以及令牌出现在键列表和日志中。
func tokenKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:16])
}

// jitter 给 TTL 加 ±10% 抖动，避免同批键在同一时刻过期造成回源尖峰。
func jitter(ttl time.Duration) time.Duration {
	span := ttl / 5
	if span <= 0 {
		return ttl
	}
	return ttl - ttl/10 + time.Duration(rand.Int64N(int64(span)))
}

// encode 序列化缓存值，失败时返回 false 表示跳过缓存。
func encode(value any) ([]byte, bool) {
	data, err := json.Marshal(value)
	if err != nil {
		slog.Debug("cache encode error", "error", err)
		return nil, false
	}
	return data, true
}

// decode 反序列化缓存值，失败时按未命中处理。
func decode(data []byte, target any) bool {
	if err := json.Unmarshal(data, target); err != nil {
		slog.Debug("cache decode error", "error", err)
		return false
	}
	return true
}
