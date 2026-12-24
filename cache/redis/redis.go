// Package redis 提供基于 Redis 的缓存实现，用于多实例部署时共享缓存数据。
package redis

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/wingfeng/idx-oauth2/cache"
)

// defaultTimeout 是单次 Redis 操作的超时时间，超过后按缓存未命中处理，避免拖慢业务请求。
const defaultTimeout = 200 * time.Millisecond

// Cache 是 cache.Cache 的 Redis 实现。
type Cache struct {
	client  goredis.UniversalClient
	timeout time.Duration
	hits    int64
	misses  int64
	errs    int64
}

// New 使用给定的 Redis 客户端创建缓存，client 可以是 *redis.Client 或 *redis.ClusterClient。
// 缓存操作失败一律降级为未命中，不影响业务回源。
func New(client goredis.UniversalClient) *Cache {
	return &Cache{client: client, timeout: defaultTimeout}
}

func (c *Cache) Get(key string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	value, err := c.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			atomic.AddInt64(&c.misses, 1)
			return nil, false
		}
		atomic.AddInt64(&c.errs, 1)
		return nil, false
	}
	atomic.AddInt64(&c.hits, 1)
	return value, true
}

func (c *Cache) Set(key string, value []byte, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	if err := c.client.Set(ctx, key, value, ttl).Err(); err != nil {
		atomic.AddInt64(&c.errs, 1)
	}
}

func (c *Cache) Delete(keys ...string) {
	if len(keys) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	if err := c.client.Del(ctx, keys...).Err(); err != nil {
		atomic.AddInt64(&c.errs, 1)
	}
}

func (c *Cache) Stats() cache.Stats {
	return cache.Stats{
		Hits:   atomic.LoadInt64(&c.hits),
		Misses: atomic.LoadInt64(&c.misses),
		Errors: atomic.LoadInt64(&c.errs),
	}
}
