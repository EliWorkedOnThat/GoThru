package main

//Imports
import (
	"crypto/rand"
	"errors"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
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
		logActivity(c.Request.Context(), db, id, actionAccountCreated, "", "")
		c.JSON(http.StatusCreated, gin.H{"id": id})
	}
}

// Login Handler Function
func loginHandler(db *pgxpool.Pool, sessions *sessionStore) gin.HandlerFunc {
	//Read the signing secret once when the server starts. Stop right away if it is missing, so we never sign tokens with an empty key.
	secret := []byte(os.Getenv("JWT_SECRET"))
	if len(secret) < 32 {
		log.Fatal("JWT_SECRET is missing or too short (needs at least 32 characters) in .env")
	}
	const tokenLifetime = 3 * time.Hour

	//Hash of a random password nobody knows, made once at startup with the same cost as real accounts.
	//Used when an email isn't found, so that path runs bcrypt too and takes as long as a wrong password.
	dummyHash, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
	if err != nil {
		log.Fatal(err)
	}

	//3 wrong passwords from one IP lock that IP out of login for 1 hour.
	lockout := newLoginLockout(3, time.Hour)

	return func(c *gin.Context) {
		var req LoginRequest //Same Workflow here binding the login request and catching any errors.
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		//Check the lockout before the database or bcrypt, so a locked IP learns nothing about the password.
		//The answer doesn't depend on the email either, so it can't be used to find out which emails exist.
		ip := c.ClientIP()
		if wait, ok := lockout.allow(ip); !ok {
			c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed login attempts, try again later"})
			return
		}

		//Look up the account by email and pull out the stored password hash.
		var id, hash string
		err := db.QueryRow(c.Request.Context(),
			`SELECT id, password_hash FROM accounts WHERE email = $1`,
			req.Email,
		).Scan(&id, &hash)

		//No account with that email. Same message as a wrong password so nobody can find out which emails exist.
		//Same timing too: compare against the dummy hash (always fails) so this answer isn't faster than a real check.
		if errors.Is(err, pgx.ErrNoRows) {
			_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(req.Password))
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "database error"})
			return
		}

		//bcrypt hashes the given password the same way and compares it with the stored hash.
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
			//The email belongs to a real account, so record the failed try: the owner can spot someone guessing their password.
			logActivity(c.Request.Context(), db, id, actionLoginFailed, "", "")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid email or password"})
			return
		}
		lockout.succeeded(ip) //Correct password: wipe this IP's wrong tries.

		//Start a server-side session, so logout can end this token right away.
		now := time.Now()
		expires := now.Add(tokenLifetime)
		sessionID := sessions.create(id, expires)

		//Build a JWT: the user's ID, the session ID, plus issue and expiry times, signed with our secret. Changing any part breaks the signature.
		claims := jwt.RegisteredClaims{
			ID:        sessionID,
			Subject:   id,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expires),
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
		if err != nil {
			sessions.revoke(sessionID) //No token was sent, so don't leave a session behind that nobody can use.
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create login token"})
			return
		}

		//If authentication is successful, we create a secure cookie with the users ID and send it back to the client.
		cookie := &http.Cookie{
			Name:     "auth_token",
			Value:    token,
			Path:     "/",
			MaxAge:   int(tokenLifetime.Seconds()), // 3 hour, same as the token's expiry
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
		}
		c.SetCookieData(cookie)
		logActivity(c.Request.Context(), db, id, actionLogin, "", "")
		//Redirect to menu page after logging in and getting a session token.
		//Only one response can be sent, so no c.JSON before this. 303 tells the client to follow up with a GET, not repeat the POST.
		c.Redirect(http.StatusSeeOther, "/menu")
	}
}
