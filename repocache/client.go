package repocache

import (
	"strings"
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedClientRepository struct {
	inner     repo.ClientRepository
	cache     cache.Cache
	prefix    string
	ttl       time.Duration
	newClient func() model.IClient
}

func (r *cachedClientRepository) GetClientByClientID(id string) (model.IClient, error) {
	key := r.prefix + strings.ToLower(id)
	if data, ok := r.cache.Get(key); ok {
		client := r.newClient()
		if decode(data, client) {
			return client, nil
		}
	}
	client, err := r.inner.GetClientByClientID(id)
	if err != nil || client == nil {
		return client, err
	}
	if data, ok := encode(client); ok {
		r.cache.Set(key, data, jitter(r.ttl))
	}
	return client, nil
}
