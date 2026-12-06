package main

//Imports
import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Handler to respond to ping requests. This just checks if we are live not definitive we can serve anything.
func pingHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}
