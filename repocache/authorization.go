package repocache

import (
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedAuthorizationRepository struct {
	inner  repo.AuthorizationRepository
	cache  cache.Cache
	prefix string
	ttl    time.Duration
}

func (r *cachedAuthorizationRepository) Save(authorization *model.Authorization) {
	r.inner.Save(authorization)
	r.store(authorization)
}

func (r *cachedAuthorizationRepository) Remove(authorization *model.Authorization) {
	r.inner.Remove(authorization)
	r.cache.Delete(r.keys(authorization)...)
}

func (r *cachedAuthorizationRepository) GetAuthorizationByAccessToken(token string) *model.Authorization {
	return r.lookup(token, r.inner.GetAuthorizationByAccessToken)
}

func (r *cachedAuthorizationRepository) GetAuthorizationByCode(code string) *model.Authorization {
	return r.lookup(code, r.inner.GetAuthorizationByCode)
}

func (r *cachedAuthorizationRepository) GetAuthorizationByRefreshToken(token string) *model.Authorization {
	return r.lookup(token, r.inner.GetAuthorizationByRefreshToken)
}

func (r *cachedAuthorizationRepository) GetAuthorizationByDeviceCode(deviceCode string) *model.Authorization {
	return r.lookup(deviceCode, r.inner.GetAuthorizationByDeviceCode)
}

func (r *cachedAuthorizationRepository) GetAuthorizationByUserCode(userCode string) *model.Authorization {
	return r.lookup(userCode, r.inner.GetAuthorizationByUserCode)
}

func (r *cachedAuthorizationRepository) lookup(value string, load func(string) *model.Authorization) *model.Authorization {
	if value == "" {
		return load(value)
	}
	key := r.prefix + tokenKey(value)
	if v, ok := r.cache.Get(key); ok {
		if authorization, ok := v.(*model.Authorization); ok {
			return clone(authorization)
		}
	}
	authorization := load(value)
	if authorization == nil {
		return nil
	}
	r.store(authorization)
	return authorization
}

// store 以副本形式写入所有非空查找键，TTL 被授权自身的过期时间截断。
func (r *cachedAuthorizationRepository) store(authorization *model.Authorization) {
	now := time.Now()
	stored := clone(authorization)
	for key, expireAt := range r.keysWithExpiry(authorization) {
		ttl := r.ttl
		if left := expireAt.Sub(now); left < ttl {
			ttl = left
		}
		if ttl <= 0 {
			continue
		}
		r.cache.Set(key, stored, jitter(ttl))
	}
}

func (r *cachedAuthorizationRepository) keys(authorization *model.Authorization) []string {
	m := r.keysWithExpiry(authorization)
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}

// keysWithExpiry 返回授权对象各查找值对应的缓存键及其逻辑过期时间。
func (r *cachedAuthorizationRepository) keysWithExpiry(authorization *model.Authorization) map[string]time.Time {
	result := make(map[string]time.Time, 5)
	expireAt := time.Unix(authorization.ExpiresAt, 0)
	refreshExpireAt := expireAt
	if authorization.RefreshTokenExpiresAt > 0 {
		refreshExpireAt = time.Unix(authorization.RefreshTokenExpiresAt, 0)
	}
	add := func(value string, bound time.Time) {
		if value == "" {
			return
		}
		result[r.prefix+tokenKey(value)] = bound
	}
	add(authorization.Code, expireAt)
	add(authorization.AccessToken, expireAt)
	add(authorization.RefreshToken, refreshExpireAt)
	add(authorization.DeviceCode, expireAt)
	add(authorization.UserCode, expireAt)
	return result
}

// clone 返回浅拷贝，避免调用方修改授权对象时污染缓存中的副本。
func clone(authorization *model.Authorization) *model.Authorization {
	if authorization == nil {
		return nil
	}
	stored := *authorization
	return &stored
}
