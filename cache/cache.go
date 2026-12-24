package cache

import "time"

// Cache 是进程内缓存的最小契约。
type Cache interface {
	// Get 返回键对应的值，第二个返回值表示键存在且未过期。
	Get(key string) (any, bool)
	// Set 写入键值，ttl 到期后该键自动失效。
	Set(key string, value any, ttl time.Duration)
	// Delete 批量删除键。
	Delete(keys ...string)
	// Stats 返回累计的命中统计。
	Stats() Stats
}

// Stats 记录缓存的命中情况，用于观测。
type Stats struct {
	Hits   int64
	Misses int64
	Evicts int64
}
