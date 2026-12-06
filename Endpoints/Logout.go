package main

//Imports
import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Logout Endpoint: ends the session on the server and deletes the auth cookie.
func endSessionHandler(sessions *sessionStore) gin.HandlerFunc {
	return func(c *gin.Context) {
		//Remove the session first: even if someone copied the token, it stops working right now.
		//requireAuth ran before this handler, so sessionID is always set here.
		sessions.revoke(c.GetString("sessionID"))

		//Same name and settings as the login cookie, MaxAge -1 tells the browser to delete it now.
		c.SetCookieData(&http.Cookie{
			Name:     "auth_token",
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
		})
		c.JSON(http.StatusOK, gin.H{"message": "logged out"})
	}
}
