package middleware

import (
	"net/http"
	"strings"
	"time"

	"github.com/bestruirui/octopus/internal/conf"
	"github.com/bestruirui/octopus/internal/op"
	"github.com/bestruirui/octopus/internal/server/auth"
	"github.com/bestruirui/octopus/internal/server/resp"
	"github.com/bestruirui/octopus/internal/utils/log"
	"github.com/gin-gonic/gin"
)

// nextAlignedResetTime computes the next reset timestamp.
// Daily/multi-day durations snap to 00:00 UTC; hourly durations snap to the
// next full-hour boundary; anything smaller uses a simple relative offset.
func nextAlignedResetTime(durationSec int64) int64 {
	now := time.Now().UTC()
	if durationSec >= 86400 && durationSec%86400 == 0 {
		days := int(durationSec / 86400)
		return time.Date(now.Year(), now.Month(), now.Day()+days, 0, 0, 0, 0, time.UTC).Unix()
	}
	if durationSec >= 3600 && durationSec%3600 == 0 {
		hours := int(durationSec / 3600)
		return time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+hours, 0, 0, 0, time.UTC).Unix()
	}
	return now.Unix() + durationSec
}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Authorization")
		if token == "" {
			resp.Error(c, http.StatusBadRequest, resp.ErrBadRequest)
			c.Abort()
			return
		}
		if !auth.VerifyJWTToken(strings.TrimPrefix(token, "Bearer ")) {
			resp.Error(c, http.StatusUnauthorized, resp.ErrUnauthorized)
			c.Abort()
			return
		}
		c.Next()
	}
}

func APIKeyAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		var apiKey string
		var requestType string

		if key := c.Request.Header.Get("x-api-key"); key != "" {
			apiKey = key
			requestType = "anthropic"
		} else if auth := c.Request.Header.Get("Authorization"); auth != "" {
			apiKey = strings.TrimPrefix(auth, "Bearer ")
			requestType = "openai"
		}

		if apiKey == "" {
			resp.Error(c, http.StatusUnauthorized, resp.ErrUnauthorized)
			c.Abort()
			return
		}

		if !strings.HasPrefix(apiKey, "sk-"+conf.APP_NAME+"-") {
			resp.Error(c, http.StatusUnauthorized, resp.ErrUnauthorized)
			c.Abort()
			return
		}
		apiKeyObj, err := op.APIKeyGetByAPIKey(apiKey, c.Request.Context())
		if err != nil {
			resp.Error(c, http.StatusUnauthorized, resp.ErrUnauthorized)
			c.Abort()
			return
		}
		if !apiKeyObj.Enabled {
			resp.Error(c, http.StatusUnauthorized, "API key is disabled")
			c.Abort()
			return
		}
		if apiKeyObj.ExpireAt > 0 && apiKeyObj.ExpireAt < time.Now().Unix() {
			resp.Error(c, http.StatusUnauthorized, "API key has expired")
			c.Abort()
			return
		}

		// Auto reset quota logic
		if apiKeyObj.AutoResetQuota && apiKeyObj.ResetDuration > 0 {
			now := time.Now().Unix()
			if apiKeyObj.NextResetTime == 0 {
				apiKeyObj.NextResetTime = nextAlignedResetTime(apiKeyObj.ResetDuration)
				op.APIKeyUpdate(&apiKeyObj, c.Request.Context())
			} else if now >= apiKeyObj.NextResetTime {
				if err := op.StatsAPIKeyResetAndSave(c.Request.Context(), apiKeyObj.ID); err == nil {
					apiKeyObj.NextResetTime = nextAlignedResetTime(apiKeyObj.ResetDuration)
					op.APIKeyUpdate(&apiKeyObj, c.Request.Context())
					log.Infof("inline quota reset for api key %d, next reset at %s",
						apiKeyObj.ID, time.Unix(apiKeyObj.NextResetTime, 0).UTC().Format(time.RFC3339))
				}
			}
		}

		statsAPIKey := op.StatsAPIKeyGet(apiKeyObj.ID)
		if apiKeyObj.MaxCost > 0 && !apiKeyObj.IsFlatFee && apiKeyObj.MaxCost < statsAPIKey.StatsMetrics.OutputCost+statsAPIKey.StatsMetrics.InputCost {
			c.Set("quota_exceeded", true)
		}
		c.Set("is_flat_fee", apiKeyObj.IsFlatFee)
		c.Set("request_type", requestType)
		c.Set("supported_models", apiKeyObj.SupportedModels)
		c.Set("api_key_id", apiKeyObj.ID)
		c.Next()
	}
}
