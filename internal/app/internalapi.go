package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/s3"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

// pendingItem is one row the shipper should drain.
type pendingItem struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	ReceivedAt time.Time `json:"received_at"`
	Size       int64     `json:"size"`
	Sha256     string    `json:"sha256"`
	Attempts   int       `json:"attempts"`
}

// handlePending lists spooled rows for the sidecar shipper.
func (s *Server) handlePending(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.Pending(r.Context(), 100)
	if err != nil {
		s.log.Error("internal: pending failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	items := make([]pendingItem, 0, len(rows))
	for _, rec := range rows {
		items = append(items, pendingItem{
			ID:         rec.ID,
			Name:       derefStr(rec.Filename),
			ReceivedAt: rec.ReceivedAt,
			Size:       derefInt64(rec.SizeBytes),
			Sha256:     derefStr(rec.Sha256),
			Attempts:   rec.Attempts,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}

// handleInternalBlob streams a spooled file to the shipper.
func (s *Server) handleInternalBlob(w http.ResponseWriter, r *http.Request) {
	rec, err := s.st.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("internal: blob get failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	name := derefStr(rec.Filename)
	if name == "" {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(s.spool.Path(rec.ID, name, rec.ReceivedAt))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	size := int64(-1)
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	writeAttachment(w, name, size, f)
}

// handleAck records the shipper's outcome for one row. The object key is
// derived here, so the shipper never has to send it back.
func (s *Server) handleAck(w http.ResponseWriter, r *http.Request) {
	var ack struct {
		ID    string `json:"id"`
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&ack); err != nil {
		http.Error(w, "malformed ack", http.StatusBadRequest)
		return
	}
	if ack.ID == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	rec, err := s.st.Get(r.Context(), ack.ID)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("internal: ack get failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	if !ack.OK {
		if err := s.st.MarkFailed(r.Context(), ack.ID, ack.Error); err != nil {
			s.log.Error("internal: ack mark failed", "id", ack.ID, "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	key := s3.ObjectKey(rec.ReceivedAt, derefStr(rec.Filename))
	if err := s.st.MarkShipped(r.Context(), ack.ID, key); err != nil {
		s.log.Error("internal: ack mark shipped", "id", ack.ID, "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if name := derefStr(rec.Filename); name != "" {
		s.spool.Drop(s.spool.Path(rec.ID, name, rec.ReceivedAt))
	}
	s.log.Info("shipped", "id", ack.ID, "key", key)
	w.WriteHeader(http.StatusNoContent)
}
