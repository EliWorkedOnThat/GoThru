package main

//Imports
import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Logout Endpoint: ends the session by deleting the auth cookie.
func endSessionHandler(c *gin.Context) {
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
