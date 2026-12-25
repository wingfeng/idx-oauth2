package endpoint

import (
	"log/slog"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/wingfeng/idx-oauth2/conf"
	"github.com/wingfeng/idx-oauth2/service"
)

type ILogoutController interface {
	Logout(ctx *gin.Context)
}

// LogoutController 是默认的登出实现，复用标准 end session 流程，
// 保证 /logout 与 end_session_endpoint 的行为一致。
type LogoutController struct {
	ClientService service.ClientService
	Config        *conf.Config
	EndSession    *EndSessionController
}

func (ctrl *LogoutController) Logout(ctx *gin.Context) {
	if ctrl.EndSession != nil {
		ctrl.EndSession.EndSession(ctx)
		return
	}
	//未装配 end session 控制器时退化为仅清理会话
	session := sessions.Default(ctx)
	session.Clear()
	session.Options(sessions.Options{Path: "/", MaxAge: -1, HttpOnly: true})
	if err := session.Save(); err != nil {
		slog.Error("clear session failed", "error", err)
	}
	ctx.Redirect(302, homePath(ctrl.Config))
}
