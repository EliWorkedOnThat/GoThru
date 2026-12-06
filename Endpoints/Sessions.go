package main

//Imports
import (
	"crypto/rand"
	"sync"
	"time"
)

// sessionStore is the server's list of logged in sessions. Every token carries a session ID (the JWT "jti" claim),
// and requireAuth only accepts a token whose ID is still in this list. Logout removes the ID, so a copied token
// stops working right away instead of staying valid until its 3 hour expiry.
//
// It lists the sessions that ARE valid instead of the ones that were revoked. Kept in memory, a server restart
// empties it and logs everyone out, which is safe. A revoked-list would do the opposite: after a restart
// every logged out token would work again.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]session
}

type session struct {
	userID  string
	expires time.Time
}

func newSessionStore() *sessionStore {
	s := &sessionStore{sessions: make(map[string]session)}

	//Every 10 minutes, drop sessions past their expiry. Their tokens are already rejected by the JWT expiry check,
	//this just keeps the map from growing with sessions nobody logged out of.
	go func() {
		for range time.Tick(10 * time.Minute) {
			now := time.Now()
			s.mu.Lock()
			for id, sess := range s.sessions {
				if now.After(sess.expires) {
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
		}
	}()
	return s
}

// create starts a session for the user and returns its ID. rand.Text gives 128 random bits, so IDs can't be guessed.
func (s *sessionStore) create(userID string, expires time.Time) string {
	id := rand.Text()
	s.mu.Lock()
	s.sessions[id] = session{userID: userID, expires: expires}
	s.mu.Unlock()
	return id
}

// valid reports whether the session exists, belongs to this user and hasn't expired.
func (s *sessionStore) valid(id, userID string) bool {
	s.mu.Lock()
	sess, ok := s.sessions[id]
	s.mu.Unlock()
	return ok && sess.userID == userID && time.Now().Before(sess.expires)
}

// revoke ends a session. Any request still using its token gets a 401 from then on.
func (s *sessionStore) revoke(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}
