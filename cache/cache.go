package cache

import "time"

// Cache 是缓存的统一契约，值以字节形式存取，编解码由调用方负责。
// 这样内存实现与 Redis 等外部实现可以共用同一套装饰器。
type Cache interface {
	// Get 返回键对应的值，第二个返回值表示键存在且未过期。
	Get(key string) ([]byte, bool)
	// Set 写入键值，ttl 到期后该键自动失效。
	Set(key string, value []byte, ttl time.Duration)
	// Delete 批量删除键。
	Delete(keys ...string)
	// Stats 返回累计的读写统计。
	Stats() Stats
}

// Stats 记录缓存的读写情况，用于观测。
type Stats struct {
	Hits   int64
	Misses int64
	Evicts int64
	// Errors 记录缓存本身的读写失败次数，这些失败不会影响业务，调用方会回源。
	Errors int64
}
