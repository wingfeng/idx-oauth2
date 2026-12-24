package repocache

import (
	"time"

	"github.com/wingfeng/idx-oauth2/cache"
	"github.com/wingfeng/idx-oauth2/repo"
)

type cachedConsentRepository struct {
	inner  repo.ConsentRepository
	cache  cache.Cache
	prefix string
	ttl    time.Duration
}

func (r *cachedConsentRepository) GetConsents(clientId string, principal string) ([]string, error) {
	key := r.prefix + clientId + ":" + principal
	if data, ok := r.cache.Get(key); ok {
		var scopes []string
		if decode(data, &scopes) {
			return scopes, nil
		}
	}
	scopes, err := r.inner.GetConsents(clientId, principal)
	if err != nil {
		return nil, err
	}
	if data, ok := encode(scopes); ok {
		r.cache.Set(key, data, jitter(r.ttl))
	}
	return scopes, nil
}

func (r *cachedConsentRepository) SaveConsents(clientId string, principal string, scopes []string) error {
	if err := r.inner.SaveConsents(clientId, principal, scopes); err != nil {
		return err
	}
	if data, ok := encode(scopes); ok {
		r.cache.Set(r.prefix+clientId+":"+principal, data, jitter(r.ttl))
	}
	return nil
}

func (r *cachedConsentRepository) RemoveConsents(clientId string, principal string) error {
	if err := r.inner.RemoveConsents(clientId, principal); err != nil {
		return err
	}
	r.cache.Delete(r.prefix + clientId + ":" + principal)
	return nil
}
