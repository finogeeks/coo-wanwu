package v1

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/UnicomAI/wanwu/internal/bff-service/config"
	gin_util "github.com/UnicomAI/wanwu/pkg/gin-util"
	jwt_util "github.com/UnicomAI/wanwu/pkg/jwt-util"
	"github.com/gin-gonic/gin"
)

const finsafeGateCookie = "wanwu_finsafe_gate"

// OpenFinSAFEAuditSession 给已登录用户发一张只用于 /finsafe/ 的短期 cookie。
func OpenFinSAFEAuditSession(ctx *gin.Context) {
	cfg := config.Cfg().FinSAFEAudit
	enabled := auditUpstream(cfg) != nil
	if enabled {
		token, err := bearerFromHeader(ctx)
		if err != nil {
			ctx.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		ctx.SetSameSite(http.SameSiteLaxMode)
		ctx.SetCookie(finsafeGateCookie, token, 1800, "/finsafe", "", false, true)
	}
	gin_util.Response(ctx, gin.H{"enabled": enabled}, nil)
}

// ProxyFinSAFEAudit 把 /v1/finsafe/proxy/* 转到审计守护进程，并换成审计凭证。
func ProxyFinSAFEAudit(ctx *gin.Context) {
	if ctx.Request.Method != http.MethodGet && ctx.Request.Method != http.MethodHead {
		ctx.AbortWithStatus(http.StatusMethodNotAllowed)
		return
	}
	cookie, err := ctx.Cookie(finsafeGateCookie)
	if err != nil {
		ctx.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	claims, err := jwt_util.ParseToken(cookie)
	if err != nil || claims.Subject != jwt_util.SUBJECT_USER {
		ctx.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	target := auditUpstream(config.Cfg().FinSAFEAudit)
	if target == nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	rest := strings.TrimPrefix(ctx.Param("path"), "/")
	if rest == "" || strings.Contains(rest, "..") {
		ctx.AbortWithStatus(http.StatusBadRequest)
		return
	}
	bearer := config.Cfg().FinSAFEAudit.BearerToken
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			req.URL.Path = "/" + rest
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Del("Cookie")
		},
	}
	proxy.ServeHTTP(ctx.Writer, ctx.Request)
}

func auditUpstream(cfg config.FinSAFEAuditConfig) *url.URL {
	if cfg.Upstream == "" || cfg.BearerToken == "" {
		return nil
	}
	target, err := url.Parse(cfg.Upstream)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
		return nil
	}
	return target
}

func bearerFromHeader(ctx *gin.Context) (string, error) {
	authorization := ctx.GetHeader("Authorization")
	parts := strings.SplitN(authorization, " ", 2)
	if len(parts) != 2 || parts[0] != "Bearer" || parts[1] == "" {
		return "", fmt.Errorf("token is nil")
	}
	return parts[1], nil
}
