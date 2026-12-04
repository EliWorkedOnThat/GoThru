package main

//Imports
import (
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ManageRequest picks a saved login by its Site and either edits or deletes it.
// For "edit", only send the fields you want to change: anything left out (nil) keeps its current value.
type ManageRequest struct {
	Action   string  `json:"action" binding:"required,oneof=edit delete"`
	Site     string  `json:"site" binding:"required,max=200"`
	Username *string `json:"username" binding:"omitempty,max=200"`
	Email    *string `json:"email" binding:"omitempty,email"`
	Password *string `json:"password" binding:"omitempty,min=1,max=1000"`
}

// Manage Endpoint: edit or delete one of the user's saved logins.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func manageHandler(db *pgxpool.Pool) gin.HandlerFunc {
	//Edits may include a new password, which has to be encrypted the same way /input does it.
	aead, err := newVaultCipher()
	if err != nil {
		log.Fatal(err)
	}

	return func(c *gin.Context) {
		var req ManageRequest
		if err := c.ShouldBindJSON(&req); err != nil { //Catch any errors with the binding of the JSON request.
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		//Every query is limited to the logged in user's rows, so nobody can touch someone else's vault.
		accountID := c.GetString("userID")
		ctx := c.Request.Context()

		switch req.Action {
		case "delete":
			tag, err := db.Exec(ctx,
				`DELETE FROM credentials WHERE account_id = $1 AND site = $2`,
				accountID, req.Site,
			)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
				return
			}
			if tag.RowsAffected() == 0 {
				c.JSON(http.StatusNotFound, gin.H{"error": "no saved login for that site"})
				return
			}
			logActivity(ctx, db, accountID, actionCredentialDeleted, req.Site, "")
			c.JSON(http.StatusOK, gin.H{"message": "deleted"})

		case "edit":
			if req.Username == nil && req.Email == nil && req.Password == nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "nothing to edit: send username, email or password"})
				return
			}

			//Only encrypt when a new password was sent. A nil slice is stored as NULL, so COALESCE below keeps the old one.
			var encrypted []byte
			if req.Password != nil {
				encrypted, err = encryptSecret(aead, *req.Password, accountID)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": "could not encrypt password"})
					return
				}
			}

			//COALESCE(new, old): a field that was not sent arrives as NULL and the current value is kept.
			tag, err := db.Exec(ctx,
				`UPDATE credentials
				 SET username           = COALESCE($3, username),
				     email              = COALESCE($4, email),
				     password_encrypted = COALESCE($5, password_encrypted)
				 WHERE account_id = $1 AND site = $2`,
				accountID, req.Site, req.Username, req.Email, encrypted,
			)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
				return
			}
			if tag.RowsAffected() == 0 {
				c.JSON(http.StatusNotFound, gin.H{"error": "no saved login for that site"})
				return
			}
			//Record which fields changed (names only, never the new values).
			var changed []string
			if req.Username != nil {
				changed = append(changed, "username")
			}
			if req.Email != nil {
				changed = append(changed, "email")
			}
			if req.Password != nil {
				changed = append(changed, "password")
			}
			logActivity(ctx, db, accountID, actionCredentialUpdated, req.Site, strings.Join(changed, ","))
			c.JSON(http.StatusOK, gin.H{"message": "updated"})
		}
	}
}
