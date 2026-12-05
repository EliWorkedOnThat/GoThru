package main

//Imports
import (
	"log"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CredentialReturn is one saved login sent back to the user, with the password decrypted. Empty username/email are left out.
type CredentialReturn struct {
	Site     string `json:"site"`
	Username string `json:"username,omitempty"`
	Email    string `json:"email,omitempty"`
	Password string `json:"password"`
}

// Credentials Endpoint: shows the logged in user's saved logins with their passwords decrypted.
// Optional query parameter: ?site=github.com to only show one site.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func showCredentials(db *pgxpool.Pool) gin.HandlerFunc {
	//Build the cipher once when the server starts, same key /input and /manage encrypt with.
	aead, err := newVaultCipher()
	if err != nil {
		log.Fatal(err)
	}

	return func(c *gin.Context) {
		//The owner comes from the verified cookie, never from the request, so nobody can read someone else's vault.
		accountID := c.GetString("userID")
		site := c.Query("site")
		ctx := c.Request.Context()

		//An empty site parameter means "all sites", handled by the ($2 = '' OR ...) check.
		rows, err := db.Query(ctx,
			`SELECT site, username, email, password_encrypted
			 FROM credentials
			 WHERE account_id = $1 AND ($2 = '' OR site = $2)
			 ORDER BY site`,
			accountID, site,
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}
		defer rows.Close()

		creds := []CredentialReturn{} //Not nil, so an empty vault is sent as [] instead of null.
		for rows.Next() {
			var cr CredentialReturn
			var encrypted []byte
			if err := rows.Scan(&cr.Site, &cr.Username, &cr.Email, &encrypted); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
				return
			}
			//Decryption fails if the row was changed, belongs to another account, or CREDENTIALS_KEY changed since it was saved.
			cr.Password, err = decryptSecret(aead, encrypted, accountID)
			if err != nil {
				log.Printf("could not decrypt credential for site %q of account %s: %v", cr.Site, accountID, err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": "could not decrypt a saved password"})
				return
			}
			creds = append(creds, cr)
		}
		if err := rows.Err(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}

		//Asked for one site that isn't saved: say so instead of sending an empty list.
		if site != "" && len(creds) == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "no saved login for that site"})
			return
		}

		//Record that passwords were shown, so the owner can spot someone else reading their vault. Only the count, never the values.
		logActivity(ctx, db, accountID, actionCredentialViewed, site, strconv.Itoa(len(creds))+" shown")

		//The response holds plain text passwords: tell browsers and proxies not to keep a copy.
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, gin.H{"credentials": creds})
	}
}
