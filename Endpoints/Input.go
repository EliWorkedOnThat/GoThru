package main

//Imports
import (
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CredentialRequest is a login the user wants to save for another site or app.
type CredentialRequest struct {
	Site     string `json:"site" binding:"required,max=200"`
	Username string `json:"username" binding:"max=200"`
	Email    string `json:"email" binding:"omitempty,email"`
	Password string `json:"password" binding:"required,max=1000"`
}

// Input Endpoint: saves a site's username, email and password for the logged in user.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func inputHandler(db *pgxpool.Pool) gin.HandlerFunc {
	//Build the cipher once when the server starts. Stop right away if the key is missing, same as JWT_SECRET.
	aead, err := newVaultCipher()
	if err != nil {
		log.Fatal(err)
	}

	return func(c *gin.Context) {
		var req CredentialRequest
		if err := c.ShouldBindJSON(&req); err != nil { //Catch any errors with the binding of the JSON request.
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		//A saved login needs something to log in with besides the password.
		if req.Username == "" && req.Email == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "username or email is required"})
			return
		}

		//The owner comes from the verified cookie, never from the request body, so nobody can save into someone else's vault.
		accountID := c.GetString("userID")

		encrypted, err := encryptSecret(aead, req.Password, accountID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not encrypt password"})
			return
		}

		var id string
		err = db.QueryRow(c.Request.Context(),
			`INSERT INTO credentials (account_id, site, username, email, password_encrypted)
			 VALUES ($1, $2, $3, $4, $5)
			 RETURNING id`,
			accountID, req.Site, req.Username, req.Email, encrypted,
		).Scan(&id)
		if err != nil {
			// 23505 = Postgres "unique_violation": this user already saved a login for this site.
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				c.JSON(http.StatusConflict, gin.H{"error": "a login for this site is already saved, use /manage to edit it"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}
		logActivity(c.Request.Context(), db, accountID, actionCredentialSaved, req.Site, "")
		c.JSON(http.StatusCreated, gin.H{"message": "credential saved", "id": id})
	}
}
