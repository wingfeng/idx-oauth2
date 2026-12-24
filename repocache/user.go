package repocache

import (
	"strings"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedUserRepository struct {
	inner  repo.UserRepository
	cache  cache.Cache
	prefix string
	ttl    time.Duration
}

func (r *cachedUserRepository) GetUser(userId string) (model.IUser, error) {
	key := r.prefix + "id:" + userId
	if v, ok := r.cache.Get(key); ok {
		if user, ok := v.(model.IUser); ok {
			return user, nil
		}
	}
	user, err := r.inner.GetUser(userId)
	if err != nil || user == nil {
		return user, err
	}
	r.cache.Set(key, user, jitter(r.ttl))
	return user, nil
}

func (r *cachedUserRepository) GetUserByName(userName string) (model.IUser, error) {
	key := r.prefix + "name:" + strings.ToLower(userName)
	if v, ok := r.cache.Get(key); ok {
		if user, ok := v.(model.IUser); ok {
			return user, nil
		}
	}
	user, err := r.inner.GetUserByName(userName)
	if err != nil || user == nil {
		return user, err
	}
	r.cache.Set(key, user, jitter(r.ttl))
	return user, nil
}

func (r *cachedUserRepository) GetUserPasswordHash(userName string) (string, error) {
	key := r.prefix + "pwd:" + strings.ToLower(userName)
	if v, ok := r.cache.Get(key); ok {
		if hash, ok := v.(string); ok {
			return hash, nil
		}
	}
	hash, err := r.inner.GetUserPasswordHash(userName)
	if err != nil {
		return "", err
	}
	if hash == "" {
		return "", nil
	}
	r.cache.Set(key, hash, jitter(r.ttl))
	return hash, nil
}
