package oauth2

import "github.com/wingfeng/idx-oauth2/repocache"

type tenantOptions struct {
	cacheStore *repocache.Store
}

// Option 定制 Tenant 的装配方式。
type Option func(*tenantOptions)

// WithCache 让 Tenant 用缓存装饰器包装客户端、授权、同意仓储；
// 若 userService 是 *service.DefaultUserService，其 UserRepository 也会被包装。
func WithCache(store *repocache.Store) Option {
	return func(options *tenantOptions) {
		options.cacheStore = store
	}
}
