package main

//Imports
import (
	"sync"
	"time"
)

// loginLockout counts login attempts per IP. After maxAttempts wrong tries that IP is locked out of /auth/login for lockFor.
// It counts per IP, not per email, so nobody can lock the real owner out of their account from another machine.
type loginLockout struct {
	mu          sync.Mutex
	clients     map[string]*loginAttempts
	maxAttempts int
	lockFor     time.Duration
}

type loginAttempts struct {
	count       int       //Attempts since the last correct password.
	lastTry     time.Time //After lockFor with no attempts, the count starts over.
	lockedUntil time.Time //Zero while the IP isn't locked.
}

func newLoginLockout(maxAttempts int, lockFor time.Duration) *loginLockout {
	l := &loginLockout{
		clients:     make(map[string]*loginAttempts),
		maxAttempts: maxAttempts,
		lockFor:     lockFor,
	}

	//Every 10 minutes, forget IPs that are past their lock and quiet for lockFor, so the map doesn't grow forever.
	go func() {
		for range time.Tick(10 * time.Minute) {
			now := time.Now()
			l.mu.Lock()
			for ip, a := range l.clients {
				if l.stale(a, now) {
					delete(l.clients, ip)
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

// stale reports whether an IP is past its lock (or was never locked) and hasn't tried in lockFor, so it starts fresh.
func (l *loginLockout) stale(a *loginAttempts, now time.Time) bool {
	return now.After(a.lockedUntil) && now.Sub(a.lastTry) > l.lockFor
}

// allow runs before the password is checked. If the IP is locked it returns false and how long is left.
// The attempt is counted here, up front, instead of after a wrong password: otherwise 50 requests sent at the
// same moment would all pass this check before the first failure was recorded, and get 50 guesses instead of 3.
func (l *loginLockout) allow(ip string) (time.Duration, bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	a, ok := l.clients[ip]
	if !ok || l.stale(a, now) {
		a = &loginAttempts{}
		l.clients[ip] = a
	}
	if now.Before(a.lockedUntil) {
		return a.lockedUntil.Sub(now), false //Attempts while locked don't count and don't push the unlock time back.
	}

	a.count++
	a.lastTry = now
	if a.count >= l.maxAttempts {
		a.lockedUntil = now.Add(l.lockFor) //This is the last allowed try. If it turns out right, succeeded clears the lock.
	}
	return 0, true
}

// succeeded clears the IP's count after a correct password, so old mistakes don't count toward the next lock.
func (l *loginLockout) succeeded(ip string) {
	l.mu.Lock()
	delete(l.clients, ip)
	l.mu.Unlock()
}
