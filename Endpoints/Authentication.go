package main

//Imports
import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// Account Data Type and Structure
type SignupRequest struct {
	Username string `json:"username" binding:"required,alphanum,min=3,max=20"`
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=8,max=72"`
}

// LoginRequest struct to handle Login requests
type LoginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required"`
}

// Signup Handler Function
func signupHandler(db *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req SignupRequest                          //This will be used to bind the incoming JSON request to the SignUpRequest struct.
		if err := c.ShouldBindJSON(&req); err != nil { //Catch any errors with the binding of the JSON request.
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		//Storing a hash of the password instead of plain text for obvious security reasons.
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
			return
		}
		var id string
		err = db.QueryRow(c.Request.Context(),
			`INSERT INTO accounts (username, email, password_hash)
			 VALUES ($1, $2, $3)
			 RETURNING id`,
			req.Username, req.Email, string(hash),
		).Scan(&id)
		if err != nil {
			// 23505 = Postgres "unique_violation" (username or email already taken)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				c.JSON(http.StatusConflict, gin.H{"error": "username or email already taken"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}
		c.JSON(http.StatusCreated, gin.H{"id": id})
	}
}

// Login Handler Function
func loginHandler(db *pgxpool.Pool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req LoginRequest //Same Workflow here binding the login request and catching any errors.
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		//Look up the account by email and pull out the stored password hash.
		var id, hash string
		err := db.QueryRow(c.Request.Context(),
			`SELECT id, password_hash FROM accounts WHERE email = $1`,
			req.Email,
		).Scan(&id, &hash)

		//No account with that email. Same message as a wrong password so nobody can find out which emails exist.
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}

		//bcrypt hashes the given password the same way and compares it with the stored hash.
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"})
			return
		}

		//If authentication is successful, we create a secure cookie with the users ID and send it back to the client.
		cookie := &http.Cookie{
			Name:     "auth_token",
			Value:    "sec2007_token" + id,
			MaxAge:   3600 * 3, // 3 hour,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
		}
		c.SetCookieData(cookie)
		c.JSON(http.StatusOK, gin.H{"message": "logged in", "id": id})
	}
}
