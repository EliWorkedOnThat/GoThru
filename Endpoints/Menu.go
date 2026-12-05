package main

//Imports
import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Main function: connects to the database and registers every route.
func main() {
	db, err := connectDB(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	r := gin.Default()

	//Public routes: the only pages a user can reach without being logged in.
	auth := r.Group("/auth")
	auth.POST("/signup", signupHandler(db))
	auth.POST("/login", loginHandler(db))

	//Every route in this group runs requireAuth first, so only logged in users get through.
	protected := r.Group("/", requireAuth())
	protected.GET("/", infoHandler)
	protected.GET("/menu", menuHandler)
	protected.GET("/history", historyHandler(db))
	protected.POST("/manage", manageHandler(db))
	protected.POST("/input", inputHandler(db))
	protected.GET("/credentials", showCredentials(db))

	r.Run() // listen and serve on 0.0.0.0:8080
}

// Info Endpoint
func infoHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "Welcome to GoThru Authentication API",
		"endpoints": []string{
			"/auth/signup -- Create an account",
			"/auth/login -- Log in",
			"/menu -- Pick where to go next",
			"/history -- Look at recent activity (?limit=N, ?site=name)",
			"/manage -- Edit or delete a saved login by site",
			"/input -- Save a login for another site or app",
			"/credentials -- Show your saved logins (?site=name)",
		},
	})
}

// Menu Endpoint: where the user lands after logging in.
func menuHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"userID":  c.GetString("userID"),
		"options": []string{"/history", "/manage", "/input", "/credentials"},
	})
}

// Function to check authentication status of a user.
func requireAuth() gin.HandlerFunc {
	//Read the signing secret once when the server starts, same check as in loginHandler.
	secret := []byte(os.Getenv("JWT_SECRET"))
	if len(secret) < 32 {
		log.Fatal("JWT_SECRET is missing or too short (needs at least 32 characters) in .env")
	}

	return func(c *gin.Context) {
		//No cookie means the user never logged in (or it expired and the browser dropped it).
		tokenStr, err := c.Cookie("auth_token")
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "not logged in"})
			return
		}

		//Check the signature and expiry. Only accept HS256 so nobody can swap in a different signing method.
		claims := &jwt.RegisteredClaims{}
		_, err = jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
			return secret, nil
		}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired session"})
			return
		}

		//Token is valid: store the user's ID so the next handlers can read it with c.GetString("userID").
		c.Set("userID", claims.Subject)
		c.Next()
	}
}
