package redis

import (
	"bytes"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func newCache(t *testing.T) (*Cache, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return New(client), server
}

func TestCacheSetGet(t *testing.T) {
	c, _ := newCache(t)
	c.Set("k", []byte("v"), time.Minute)
	value, ok := c.Get("k")
	if !ok || !bytes.Equal(value, []byte("v")) {
		t.Fatalf("expect cached value, got %v %v", value, ok)
	}
	if _, ok := c.Get("missing"); ok {
		t.Fatal("expect miss for missing key")
	}
}

func TestCacheExpire(t *testing.T) {
	c, server := newCache(t)
	c.Set("k", []byte("v"), time.Minute)
	server.FastForward(2 * time.Minute)
	if _, ok := c.Get("k"); ok {
		t.Fatal("expect expired key to be removed")
	}
}

func TestCacheDelete(t *testing.T) {
	c, _ := newCache(t)
	c.Set("a", []byte("1"), time.Minute)
	c.Set("b", []byte("2"), time.Minute)
	c.Delete("a")
	if _, ok := c.Get("a"); ok {
		t.Fatal("expect deleted key to be removed")
	}
	if _, ok := c.Get("b"); !ok {
		t.Fatal("expect other keys to stay")
	}
}

func TestCacheStats(t *testing.T) {
	c, _ := newCache(t)
	c.Set("k", []byte("v"), time.Minute)
	c.Get("k")
	c.Get("missing")
	stats := c.Stats()
	if stats.Hits != 1 || stats.Misses != 1 {
		t.Fatalf("unexpected stats %+v", stats)
	}
}

func TestCacheDegradesWhenRedisUnavailable(t *testing.T) {
	c, server := newCache(t)
	server.Close()
	// 连接失败时按未命中处理，不阻塞业务回源
	if _, ok := c.Get("k"); ok {
		t.Fatal("expect miss when redis is unavailable")
	}
	c.Set("k", []byte("v"), time.Minute)
	if stats := c.Stats(); stats.Errors == 0 {
		t.Fatal("expect errors to be counted")
	}
}
