package repocache

import (
	"strings"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedClientRepository struct {
	inner  repo.ClientRepository
	cache  cache.Cache
	prefix string
	ttl    time.Duration
}

func (r *cachedClientRepository) GetClientByClientID(id string) (model.IClient, error) {
	key := r.prefix + strings.ToLower(id)
	if v, ok := r.cache.Get(key); ok {
		if client, ok := v.(model.IClient); ok {
			return client, nil
		}
	}
	client, err := r.inner.GetClientByClientID(id)
	if err != nil || client == nil {
		return client, err
	}
	r.cache.Set(key, client, jitter(r.ttl))
	return client, nil
}
