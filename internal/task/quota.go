package task

import (
	"context"
	"time"

	"github.com/bestruirui/octopus/internal/op"
	"github.com/bestruirui/octopus/internal/utils/log"
)

// nextAlignedResetTime computes the next reset timestamp.
// For daily (or multi-day) durations it snaps to 00:00 UTC on the appropriate
// future day so that every key on the same cadence resets at the same wall-clock
// moment.  Sub-day durations use simple relative offsets.
func nextAlignedResetTime(durationSec int64) int64 {
	now := time.Now().UTC()

	if durationSec >= 86400 && durationSec%86400 == 0 {
		// Daily or multi-day cadence – anchor to the next UTC midnight boundary.
		days := int(durationSec / 86400)
		next := time.Date(now.Year(), now.Month(), now.Day()+days, 0, 0, 0, 0, time.UTC)
		return next.Unix()
	}

	if durationSec >= 3600 && durationSec%3600 == 0 {
		// Hourly cadence – anchor to the next full-hour boundary.
		hours := int(durationSec / 3600)
		next := time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+hours, 0, 0, 0, time.UTC)
		return next.Unix()
	}

	// Sub-hourly (minutes, arbitrary): simple relative offset.
	return now.Unix() + durationSec
}

func CheckAndResetQuotas() {
	ctx := context.Background()
	keys, err := op.APIKeyList(ctx)
	if err != nil {
		log.Errorf("failed to list api keys for quota reset: %v", err)
		return
	}

	now := time.Now().Unix()
	for _, key := range keys {
		if !key.AutoResetQuota || key.ResetDuration <= 0 {
			continue
		}

		if key.NextResetTime == 0 {
			// First time seeing this key – schedule the next reset without
			// clearing anything yet.
			key.NextResetTime = nextAlignedResetTime(key.ResetDuration)
			if err := op.APIKeyUpdate(&key, ctx); err != nil {
				log.Errorf("failed to initialise next reset time for key %s: %v", key.Name, err)
			}
			continue
		}

		if now >= key.NextResetTime {
			// Reset the API-key stats both in cache and immediately in the DB
			// so the cleared quota takes effect right away.
			if err := op.StatsAPIKeyResetAndSave(ctx, key.ID); err != nil {
				log.Errorf("failed to reset stats for api key %s: %v", key.Name, err)
				continue
			}

			key.NextResetTime = nextAlignedResetTime(key.ResetDuration)
			if err := op.APIKeyUpdate(&key, ctx); err != nil {
				log.Errorf("failed to update api key next reset time for key %s: %v", key.Name, err)
			} else {
				log.Infof("reset quota for api key %s (id: %d), next reset at %s",
					key.Name, key.ID, time.Unix(key.NextResetTime, 0).UTC().Format(time.RFC3339))
			}
		}
	}
}
