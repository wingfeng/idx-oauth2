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
	if v, ok := r.cache.Get(key); ok {
		if scopes, ok := v.([]string); ok {
			return append([]string(nil), scopes...), nil
		}
	}
	scopes, err := r.inner.GetConsents(clientId, principal)
	if err != nil {
		return nil, err
	}
	r.cache.Set(key, append([]string(nil), scopes...), jitter(r.ttl))
	return scopes, nil
}

func (r *cachedConsentRepository) SaveConsents(clientId string, principal string, scopes []string) error {
	if err := r.inner.SaveConsents(clientId, principal, scopes); err != nil {
		return err
	}
	key := r.prefix + clientId + ":" + principal
	r.cache.Set(key, append([]string(nil), scopes...), jitter(r.ttl))
	return nil
}

func (r *cachedConsentRepository) RemoveConsents(clientId string, principal string) error {
	if err := r.inner.RemoveConsents(clientId, principal); err != nil {
		return err
	}
	r.cache.Delete(r.prefix + clientId + ":" + principal)
	return nil
}
