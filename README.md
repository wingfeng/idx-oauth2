# Golang OAuth 2.0 Server Implement IDX-OAUTH2

[![GitHub stars](https://img.shields.io/github/stars/wingfeng/idx-oauth2.svg)](https://github.com/wingfeng/idx-oauth2/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/wingfeng/idx-oauth2.svg)](https://github.com/wingfeng/idx-oauth2/network/members)
[![GitHub issues](https://img.shields.io/github/issues/wingfeng/idx-oauth2.svg)](https://github.com/wingfeng/idx-oauth2/issues)
[![Go Reference](https://pkg.go.dev/badge/github.com/wingfeng/idx-oauth2.svg)](https://pkg.go.dev/github.com/wingfeng/idx-oauth2)
[![ReportCard][reportcard-image]][reportcard-url]
[![License](https://img.shields.io/npm/l/express.svg)](LICENSE)  

## About  

This project is for who want to build your own OAUTH2 and OIDC server with golang,It use for oauth2 to support OIDC and device code grant type. Build your own repository to store users and clients authorizations. the repository provided in this module is just a sample. and it is not recommended to use it in production.  

## Features  
	
OAuth2.0 Server Implementation, Support Grant Types:  

* [Authorization Code Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
* [Implicit Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-implicit-grant-flow)
* [Resource Owner Password Credentials Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth-ropc)
* [Client Credentials Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
* [Refresh Token Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token)
* [Device Code Grant Type](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)  
Support OIDC  

## Quick Start  

### 1. Download and Install go module

```cmd
go get -u -v github.com/wingfeng/idx-oauth2
```

### 2. create your main function  

you can find the example in ./example/mainInMem.go

```go
import oauth2 "github.com/wingfeng/idx-oauth2"

func main() {

	config := conf.DefaultConfig()
	config.Scheme = "http"

	router := gin.Default()

	store := memstore.NewStore([]byte("secret"))

	sessionHandler := sessions.Sessions("mysession", store)
	router.LoadHTMLGlob("../static/*.html")
	router.Static("/img", "../static/img")
	tokenService, jwks := buildTokenService(config)
	clientRepo := buildClientRepo()
	authRepo := repo.NewInMemoryAuthorizeRepository()

	consentRepo := repo.NewInMemoryConsentRepository()

	userService := &service.DefaultUserService{
		UserRepository: buildUserRepo(),
	}
	tenant := oauth2.NewTenant(config, clientRepo, authRepo, consentRepo, userService, tokenService, jwks)

	tenant.InitOAuth2Router(router, sessionHandler)

	address := fmt.Sprintf("%s:%d", "", 9097)
	router.Run(address)
	}

```

### 3. test it with the example client  

  you can find the example client in ./example/client/main.go  it is the sample client for oauth2 from <https://github.com/go-oauth2/oauth2>, open another terminal to run followed command  

```cmd
    cd ./example/client
    go run .
```  

Open your browser with <http://localhost:9000/>  

### 4. test it other ways  

* You can also test it with <https://github.com/ECNU/Open-OAuth2Playground> or <https://oauthdebugger.com/debug>  
* Use [Jmeter](https://jmeter.apache.org/) to load the oauth2.jmx file from ./test folder to test this oauth2 server.

## Cache (optional)

The repository layer can be wrapped by an optional cache layer. It is opt-in: without `oauth2.WithCache` nothing is cached and behavior is unchanged.

```
HTTP endpoints -> services -> cached repositories -> cache (memory / redis) -> database
```

Because the cache is a repository decorator, business code and the repository interfaces stay untouched.

### Memory cache (single instance)

```go
cacheStore := repocache.New(
	cache.NewMemory(10000),                 // max entries
	"oauth2:"+config.TenantPath+":",        // key prefix, isolates tenants
	repocache.TTL{},                        // zero values fall back to 5 minutes
)

tenant := oauth2.NewTenant(config, clientRepo, authRepo, consentRepo,
	userService, tokenService, jwks,
	oauth2.WithCache(cacheStore))
```

### Redis cache (multiple instances)

```go
client := goredis.NewClient(&goredis.Options{
	Addr:     "localhost:6379",
	Password: os.Getenv("REDIS_PASSWORD"),
	DB:       0,
})

cacheStore := repocache.New(
	rediscache.New(client),
	"oauth2:"+config.TenantPath+":",
	repocache.TTL{}, // or set per kind, e.g. TTL{Client: 5 * time.Minute, User: time.Minute}
	// IClient / IUser are interfaces, tell the cache which concrete type to decode into,
	// otherwise model.Client / model.User is used and implementation-specific fields are lost.
	repocache.WithClientType(func() model.IClient { return &models.Client{} }),
	repocache.WithUserType(func() model.IUser { return &models.User{} }),
)

tenant := oauth2.NewTenant(config, clientRepo, authRepo, consentRepo,
	userService, tokenService, jwks,
	oauth2.WithCache(cacheStore))
```

Imports used above:

```go
"github.com/wingfeng/idx-oauth2/cache"
rediscache "github.com/wingfeng/idx-oauth2/cache/redis"
"github.com/wingfeng/idx-oauth2/model"
"github.com/wingfeng/idx-oauth2/repocache"
goredis "github.com/redis/go-redis/v9"
```

### TTL and keys

Zero values in `repocache.TTL` fall back to 5 minutes.

| Data | Cache key | Default TTL |
|---|---|---|
| Client | `{prefix}client:{client_id}` | `TTL.Client` (5m) |
| User | `{prefix}user:id:{id}` / `{prefix}user:name:{user_name}` / `{prefix}user:pwd:{user_name}` (user name is lowercased) | `TTL.User` (5m) |
| Consent | `{prefix}consent:{client_id}:{principal}` | `TTL.Consent` (5m) |
| Authorization | `{prefix}auth:{sha256(code / access_token / refresh_token / device_code / user_code)}` | `TTL.Authorization` (5m), capped by the authorization's own expiry |

### Behavior notes

* Reads are cache-aside; `Save` writes through and `Remove` deletes every lookup key of that authorization; saving or removing a consent updates the cache immediately.
* `UserRepository` has no write method, so call `Store.InvalidateUser(userID, userName)` after changing a user (for example a password change) to drop the cached user and password hash entries.
* Token / code values are hashed with SHA-256 in keys, so raw tokens never show up in Redis key listings or logs.
* The TTL of an authorization entry never exceeds its `ExpiresAt` (or `RefreshTokenExpiresAt` for the refresh token key), so stale entries cannot outlive the token.
* Redis errors and timeouts (200ms per call) are treated as a cache miss: requests always fall back to the repository, so an unavailable Redis only causes extra database load.
* Missing clients/users are not cached (no negative caching), so newly created objects are visible immediately.
* Concurrent misses are not collapsed into a single query (no singleflight); this is acceptable for the default TTL and client count, but a cold cache on a busy instance will issue a burst of queries.
* Password hashes are cached as well, so a password change can stay valid for up to `TTL.User`; lower `TTL.User` if that window is too long.
* Observability: `Stats()` reports `Hits`, `Misses`, `Evicts` and `Errors`.
* A custom backend only has to implement `cache.Cache` (`Get`, `Set`, `Delete`, `Stats`). Values are bytes; JSON encoding is handled by the decorators, which is why interface-typed data needs `WithClientType` / `WithUserType`.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

[reportcard-url]: https://goreportcard.com/report/github.com/wingfeng/idx-oauth2
[reportcard-image]: https://goreportcard.com/badge/github.com/wingfeng/idx-oauth2
