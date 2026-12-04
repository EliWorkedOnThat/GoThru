package main

//Imports
import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// History Endpoint: Show the user's recent activity.
// Protected by requireAuth, so the logged in user's ID is available with c.GetString("userID").
func historyHandler(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{"error": "history is not implemented yet"})
}
