package main

//Imports
import (
	"context"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

// Main function: connects to the database and registers every route.
func main() {
	db, err := connectDB(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	r := gin.Default()

	//Nothing sits in front of this server, so don't trust X-Forwarded-For: c.ClientIP() then uses the real connection address
	//and nobody can dodge the rate limiter by sending a fake IP in a header.
	if err := r.SetTrustedProxies(nil); err != nil {
		log.Fatal(err)
	}

	//First middleware, so every response gets these headers, even a 429 or a CORS preflight that stops early.
	r.Use(SecurityHeaders())

	//Setting Up CORS protection: only these frontends may read responses from browser JavaScript.
	//Only allow what the routes below actually use: GET and POST, JSON bodies, and the login cookie (AllowCredentials).
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000", "http://127.0.0.1:5500"},
		AllowMethods:     []string{"GET", "POST"},
		AllowHeaders:     []string{"Origin", "Content-Type"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	//Middleware only applies to routes registered after it, so this has to come before every route and group.
	//Every IP gets 10 requests per second, with a burst of 20.
	r.Use(RateLimiter(10, 20))

	//One shared list of logged in sessions: login adds to it, requireAuth checks it, logout removes from it.
	sessions := newSessionStore()

	//Public routes: the only pages a user can reach without being logged in.
	auth := r.Group("/auth")
	auth.POST("/signup", signupHandler(db))
	auth.POST("/login", loginHandler(db, sessions))

	//Every route in this group runs requireAuth first, so only logged in users get through.
	protected := r.Group("/", requireAuth(sessions))
	protected.GET("/", infoHandler)
	protected.GET("/menu", menuHandler)
	protected.GET("/history", historyHandler(db))
	protected.POST("/manage", manageHandler(db))
	protected.POST("/input", inputHandler(db))
	protected.GET("/credentials", showCredentials(db))
	//Health check gets a much harder limit on top of the global one: each IP gets one answer every 3 seconds.
	protected.GET("/health", RateLimiter(rate.Every(3*time.Second), 1), pingHandler)
	protected.POST("/logout", endSessionHandler(sessions))

	//Serve over HTTPS on 0.0.0.0:8080. The certificate and key were made by mkcert (local development only),
	//so start the server from the folder that holds them.
	if err := r.RunTLS(":8080", "localhost+1.pem", "localhost+1-key.pem"); err != nil {
		log.Fatal(err)
	}
}

// Security Headers Middleware
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Frame-Options", "DENY")                                          //Stops clickjacking: no other site can load our pages in a hidden frame.
		c.Header("X-Content-Type-Options", "nosniff")                                //Stops MIME sniffing: browsers can't treat a JSON response as a script or HTML.
		c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains") //Stops HTTPS downgrades: browsers refuse plain HTTP to us for a year.
		c.Header("Content-Security-Policy", "default-src 'self'")                    //Stops XSS: only scripts and resources from our own origin may load.
		c.Header("Referrer-Policy", "strict-origin")                                 //Stops URL leaks: other sites only see our domain, never the full path or query.
		c.Header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")   //Stops pages from asking for location, camera or microphone access.
		c.Next()
	}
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
			"/health -- Ping to check health status",
			"/logout -- End your session and log off",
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
func requireAuth(sessions *sessionStore) gin.HandlerFunc {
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

		//A good signature isn't enough: the session must still be live, so a token from a logged out session is refused.
		if !sessions.valid(claims.ID, claims.Subject) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired session"})
			return
		}

		//Token is valid: store the user's ID so the next handlers can read it with c.GetString("userID"),
		//and the session ID so logout knows which session to end.
		c.Set("userID", claims.Subject)
		c.Set("sessionID", claims.ID)
		c.Next()
	}
}

// Helper Function to add rate-limiting to prevent spam and abuse.
// Each IP gets its own token bucket: perSecond tokens refill every second and up to burst can be saved up.
// For slower limits use rate.Every, e.g. rate.Every(3*time.Second) means one request every 3 seconds.
func RateLimiter(perSecond rate.Limit, burst int) gin.HandlerFunc {
	//Seconds until the next token refills, sent in the Retry-After header so clients know how long to wait.
	retryAfter := strconv.Itoa(max(1, int(math.Ceil(1/float64(perSecond)))))

	type client struct {
		limiter  *rate.Limiter
		lastSeen time.Time
	}

	var (
		mu      sync.Mutex
		clients = make(map[string]*client)
	)

	//Every minute, forget clients that haven't sent a request in 3 minutes, so the map doesn't grow forever.
	//A forgotten client just starts again with a full burst, which it would have refilled by then anyway.
	go func() {
		for range time.Tick(time.Minute) {
			mu.Lock()
			for ip, cl := range clients {
				if time.Since(cl.lastSeen) > 3*time.Minute {
					delete(clients, ip)
				}
			}
			mu.Unlock()
		}
	}()

	return func(c *gin.Context) {
		ip := c.ClientIP()

		mu.Lock()
		cl, exists := clients[ip]
		if !exists {
			cl = &client{limiter: rate.NewLimiter(perSecond, burst)}
			clients[ip] = cl
		}
		cl.lastSeen = time.Now()
		mu.Unlock()

		if !cl.limiter.Allow() {
			c.Header("Retry-After", retryAfter)
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "rate limit exceeded",
			})
			return
		}

		c.Next()
	}
}
