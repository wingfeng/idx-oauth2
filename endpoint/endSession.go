package endpoint

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/wingfeng/idx-oauth2/conf"
	"github.com/wingfeng/idx-oauth2/model/request"
	"github.com/wingfeng/idx-oauth2/service"
)

// EndSessionController 实现 OpenID Connect RP-Initiated Logout。
// 客户端身份来自 id_token_hint（签名、iss 校验通过后的 aud），
// 缺少 id_token_hint 时才退回请求里的 client_id，两者冲突则拒绝请求。
type EndSessionController struct {
	ClientService    service.ClientService
	AuthorizeService service.AuthorizeService
	Config           *conf.Config
	JWKS             *conf.JWKS
}

func (c *EndSessionController) EndSession(ctx *gin.Context) {
	var req request.EndSessionRequest
	if err := ctx.ShouldBind(&req); err != nil {
		c.invalidRequest(ctx, err.Error())
		return
	}

	clientId, err := c.resolveClientId(ctx, &req)
	if err != nil {
		c.invalidRequest(ctx, err.Error())
		return
	}

	redirectUrl, err := c.resolveRedirectUrl(clientId, req.PostLogoutRedirectUri)
	if err != nil {
		c.invalidRequest(ctx, err.Error())
		return
	}
	if redirectUrl, err = appendState(redirectUrl, req.State); err != nil {
		c.invalidRequest(ctx, err.Error())
		return
	}

	session := sessions.Default(ctx)
	principal, _ := session.Get(Const_Principle).(string)
	if principal == "" {
		principal = ctx.GetString(Const_Principle)
	}
	//清空会话并删除会话 cookie，避免残留的登录标记被复用
	session.Clear()
	session.Options(sessions.Options{
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
	if err := session.Save(); err != nil {
		slog.Error("clear session failed", "error", err, "user", principal)
		ctx.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to destroy the session",
		})
		return
	}

	//登出后吊销该用户的令牌，避免 refresh token 继续换取有效令牌
	//由于令牌未记录 sid，这里只能按 用户 + 客户端 的粒度吊销
	revoked := 0
	if principal != "" && clientId != "" {
		if revoker, ok := c.AuthorizeService.(service.AuthorizationRevoker); ok {
			revoked = revoker.RevokeByPrincipal(principal, clientId)
		}
	}
	slog.Info("User logged out", "user", principal, "client_id", clientId, "revoked", revoked, "redirect", redirectUrl)

	if redirectUrl != "" {
		ctx.Redirect(http.StatusFound, redirectUrl)
		return
	}
	ctx.HTML(http.StatusOK, "endsession.html", gin.H{
		"home": homePath(c.Config),
	})
}

func (c *EndSessionController) invalidRequest(ctx *gin.Context, description string) {
	ctx.JSON(http.StatusBadRequest, gin.H{
		"error":             "invalid_request",
		"error_description": description,
	})
}

// resolveClientId 返回可信的客户端 id：优先取校验通过的 id_token_hint 的 aud，
// 仅在缺少 id_token_hint 时使用请求中的 client_id，两者同时存在时必须一致。
func (c *EndSessionController) resolveClientId(ctx *gin.Context, req *request.EndSessionRequest) (string, error) {
	clientId := strings.TrimSpace(req.ClientId)
	if strings.TrimSpace(req.IdTokenHint) == "" {
		if clientId == "" && strings.TrimSpace(req.PostLogoutRedirectUri) != "" {
			return "", errors.New("client_id or id_token_hint is required when post_logout_redirect_uri is present")
		}
		return clientId, nil
	}

	claims, err := c.parseIdTokenHint(ctx, req.IdTokenHint)
	if err != nil {
		return "", err
	}
	audience, err := idTokenAudience(claims)
	if err != nil {
		return "", err
	}
	if clientId != "" && clientId != audience {
		return "", fmt.Errorf("client_id %s does not match the audience of id_token_hint", clientId)
	}
	return audience, nil
}

// parseIdTokenHint 校验 id_token_hint 的签名与签发方。
// 过期的 id_token_hint 仍可接受（规范允许），仅在日志中记录。
func (c *EndSessionController) parseIdTokenHint(ctx *gin.Context, raw string) (jwt.MapClaims, error) {
	if c.JWKS == nil || len(c.JWKS.Keys) == 0 {
		return nil, errors.New("jwks is not configured, id_token_hint can not be verified")
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithoutClaimsValidation())
	token, err := parser.Parse(raw, func(token *jwt.Token) (interface{}, error) {
		return c.publicKey(token.Header["kid"])
	})
	if err != nil {
		return nil, fmt.Errorf("invalid id_token_hint: %w", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid id_token_hint claims")
	}
	issuer, _ := claims["iss"].(string)
	if !sameIssuer(issuer, getIssuer(ctx, c.Config)) {
		return nil, errors.New("id_token_hint is not issued by this server")
	}
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil && exp.Before(time.Now()) {
		slog.Warn("expired id_token_hint accepted for logout", "issuer", issuer)
	}
	return claims, nil
}

// publicKey 按 kid 在 JWKS 中查找公钥，无 kid 时退回第一个可用的密钥。
func (c *EndSessionController) publicKey(kid interface{}) (interface{}, error) {
	kidValue, _ := kid.(string)
	for _, k := range c.JWKS.Keys {
		var key *conf.RSAJWTKey
		switch v := k.(type) {
		case conf.RSAJWTKey:
			key = &v
		case *conf.RSAJWTKey:
			key = v
		default:
			continue
		}
		if key.PublicKey == nil {
			continue
		}
		if kidValue == "" || key.Kid == kidValue {
			return key.PublicKey, nil
		}
	}
	return nil, errors.New("no matching key found for id_token_hint")
}

// resolveRedirectUrl 只接受客户端登记的登出地址，未登记时不做任何跳转。
func (c *EndSessionController) resolveRedirectUrl(clientId string, uri string) (string, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return "", nil
	}
	if clientId == "" {
		return "", errors.New("client can not be identified, post_logout_redirect_uri is rejected")
	}
	if err := c.ClientService.ValidateLogoutUri(clientId, uri); err != nil {
		return "", err
	}
	return uri, nil
}

// appendState 把 state 原样带回到登出跳转地址，保留原有的 query 与 fragment。
func appendState(rawUrl string, state string) (string, error) {
	if rawUrl == "" || state == "" {
		return rawUrl, nil
	}
	u, err := url.Parse(rawUrl)
	if err != nil {
		return "", fmt.Errorf("invalid post_logout_redirect_uri: %w", err)
	}
	query := u.Query()
	query.Set("state", state)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func idTokenAudience(claims jwt.MapClaims) (string, error) {
	switch aud := claims["aud"].(type) {
	case string:
		if aud != "" {
			return aud, nil
		}
	case []interface{}:
		if len(aud) > 0 {
			if value, ok := aud[0].(string); ok && value != "" {
				return value, nil
			}
		}
	case jwt.ClaimStrings:
		if len(aud) > 0 {
			return aud[0], nil
		}
	}
	return "", errors.New("id_token_hint has no audience")
}

// sameIssuer 忽略结尾斜杠比较签发方，避免配置书写差异导致误判。
func sameIssuer(a string, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

func homePath(config *conf.Config) string {
	if config == nil || strings.TrimSpace(config.TenantPath) == "" {
		return "/"
	}
	return "/" + strings.Trim(config.TenantPath, "/") + "/"
}
