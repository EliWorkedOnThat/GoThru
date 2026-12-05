package main

//Imports
import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Action types stored in the history table. Use these constants instead of typing the strings, so a typo can't create a new type.
const (
	actionAccountCreated    = "account_created"
	actionLogin             = "login"
	actionLoginFailed       = "login_failed"
	actionCredentialSaved   = "credential_saved"
	actionCredentialUpdated = "credential_updated"
	actionCredentialDeleted = "credential_deleted"
	actionCredentialViewed  = "credential_viewed"
)

// HistoryEntry is one row of activity sent back to the user. Empty site/details are left out to keep responses small.
type HistoryEntry struct {
	Action  string    `json:"action"`
	Site    string    `json:"site,omitempty"`
	Details string    `json:"details,omitempty"`
	At      time.Time `json:"at"`
}

// logActivity records one event in the user's history. Never pass passwords or saved values in site or details.
// It only logs a failure instead of returning it: the user's real action already succeeded and should not fail because of the log.
func logActivity(ctx context.Context, db *pgxpool.Pool, accountID, action, site, details string) {
	_, err := db.Exec(ctx,
		`INSERT INTO history (account_id, action, site, details) VALUES ($1, $2, $3, $4)`,
		accountID, action, site, details,
	)
	if err != nil {
		log.Printf("could not record %s in history for account %s: %v", action, accountID, err)
	}
}

// History Endpoint: shows the logged in user's recent activity, newest first.
// Optional query parameters: ?limit=N (default 50, max 200) and ?site=github.com to only show one site.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func historyHandler(db *pgxpool.Pool) gin.HandlerFunc {
	const defaultLimit, maxLimit = 50, 200

	return func(c *gin.Context) {
		limit := defaultLimit
		if raw := c.Query("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > maxLimit {
				c.JSON(http.StatusBadRequest, gin.H{"error": "limit must be a number from 1 to 200"})
				return
			}
			limit = n
		}

		//An empty site parameter means "all sites", handled by the ($2 = '' OR ...) check.
		rows, err := db.Query(c.Request.Context(),
			`SELECT action, site, details, created_at
			 FROM history
			 WHERE account_id = $1 AND ($2 = '' OR site = $2)
			 ORDER BY created_at DESC
			 LIMIT $3`,
			c.GetString("userID"), c.Query("site"), limit,
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}
		defer rows.Close()

		entries := []HistoryEntry{} //Not nil, so an empty history is sent as [] instead of null.
		for rows.Next() {
			var e HistoryEntry
			if err := rows.Scan(&e.Action, &e.Site, &e.Details, &e.At); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
				return
			}
			entries = append(entries, e)
		}
		if err := rows.Err(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"history": entries})
	}
}
