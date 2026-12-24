package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

// dbFailureGrace is how long the database may fail before /healthz does. Kubernetes restarts the relay when it fails,
// which doesn't help against a short problem, and a restart in a loop would make it a long one.
const dbFailureGrace = 3 * time.Minute

type dbHealth struct {
	mu           sync.Mutex
	failingSince time.Time // zero while the database works
}

// record notes the result of a check and returns how long the database has been failing.
func (h *dbHealth) record(err error) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case err == nil && !h.failingSince.IsZero():
		log.Printf("database works again after %s", time.Since(h.failingSince).Round(time.Second))
		h.failingSince = time.Time{}
	case err != nil && h.failingSince.IsZero():
		log.Printf("database check failed: %v", err)
		h.failingSince = time.Now()
	}
	if err == nil {
		return 0
	}
	return time.Since(h.failingSince)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	// A Kubernetes probe waits one second by default. A probe that hangs up says nothing about the database.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 500*time.Millisecond)
	defer cancel()
	// SQLite waits for a lock without looking at the context, so the answer doesn't wait for SQLite.
	checked := make(chan error, 1)
	go func() { checked <- s.store.Check(ctx) }()
	var err error
	select {
	case err = <-checked:
	case <-ctx.Done():
		err = ctx.Err()
	}
	failing := s.health.record(err)
	switch {
	case err == nil:
		writeJSON(w, 200, map[string]string{"status": "ok"})
	case failing < dbFailureGrace:
		writeJSON(w, 200, map[string]string{"status": "ok", "database": "failing"})
	default:
		writeJSON(w, 503, map[string]string{"status": "error", "database": "failing"})
	}
}

// logDBError logs what the user only sees as a link that doesn't work.
func logDBError(what string, err error) {
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, context.Canceled) {
		log.Printf("%s: %v", what, err)
	}
}
