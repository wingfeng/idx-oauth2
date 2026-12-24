package repocache

import (
	"strings"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedUserRepository struct {
	inner   repo.UserRepository
	cache   cache.Cache
	prefix  string
	ttl     time.Duration
	newUser func() model.IUser
}

func (r *cachedUserRepository) GetUser(userId string) (model.IUser, error) {
	key := r.prefix + "id:" + userId
	if data, ok := r.cache.Get(key); ok {
		user := r.newUser()
		if decode(data, user) {
			return user, nil
		}
	}
	user, err := r.inner.GetUser(userId)
	if err != nil || user == nil {
		return user, err
	}
	if data, ok := encode(user); ok {
		r.cache.Set(key, data, jitter(r.ttl))
	}
	return user, nil
}

func (r *cachedUserRepository) GetUserByName(userName string) (model.IUser, error) {
	key := r.prefix + "name:" + strings.ToLower(userName)
	if data, ok := r.cache.Get(key); ok {
		user := r.newUser()
		if decode(data, user) {
			return user, nil
		}
	}
	user, err := r.inner.GetUserByName(userName)
	if err != nil || user == nil {
		return user, err
	}
	if data, ok := encode(user); ok {
		r.cache.Set(key, data, jitter(r.ttl))
	}
	return user, nil
}

func (r *cachedUserRepository) GetUserPasswordHash(userName string) (string, error) {
	key := r.prefix + "pwd:" + strings.ToLower(userName)
	if data, ok := r.cache.Get(key); ok {
		var hash string
		if decode(data, &hash) {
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
	if data, ok := encode(hash); ok {
		r.cache.Set(key, data, jitter(r.ttl))
	}
	return hash, nil
}
