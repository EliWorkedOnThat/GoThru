package main

//Imports
import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Manage Endpoint: Let the user manage their data and account.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func manageHandler(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{"error": "manage is not implemented yet"})
}
