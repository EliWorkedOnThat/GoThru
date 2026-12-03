package main

//Imports
import (
	"github.com/gin-gonic/gin"
)

// Account Data Type and Structure
type SignupRequest struct {
	Username string `json:"username" binding:"required,alphanum,min=3,max=20"`
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=8"`
}

// Helper function to handle signup requests
func signup() {
	r := gin.Default()
	r.POST("/signup", func(c *gin.Context) {
		// Handle signup logic here
	})
}

// Helper function to handle login requests
func login() {
	r := gin.Default()
	r.POST("/login", func(c *gin.Context) {
		// Handle login logic here
	})
}
