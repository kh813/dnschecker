package main

import (
	"bufio"
	"os"
	"strings"
)

const (
	defaultHistoryFile = "domain_history.txt"
	defaultMaxHistory  = 8
)

// HistoryStore persists recently checked domain names to a plain-text file.
type HistoryStore struct {
	Path       string
	MaxEntries int
}

// NewHistoryStore creates a HistoryStore with defaults when arguments are empty/non-positive.
func NewHistoryStore(path string, maxEntries int) *HistoryStore {
	if path == "" {
		path = defaultHistoryFile
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxHistory
	}
	return &HistoryStore{
		Path:       path,
		MaxEntries: maxEntries,
	}
}

// Load reads saved domains in chronological order (oldest first, newest last).
func (h *HistoryStore) Load() []string {
	file, err := os.Open(h.Path)
	if err != nil {
		return []string{}
	}
	defer file.Close()

	var history []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			history = append(history, line)
		}
	}
	return history
}

// LoadRecentFirst returns saved domains ordered from most recently used to oldest.
func (h *HistoryStore) LoadRecentFirst() []string {
	history := h.Load()
	for i, j := 0, len(history)-1; i < j; i, j = i+1, j-1 {
		history[i], history[j] = history[j], history[i]
	}
	return history
}

// Save writes domains to disk, retaining at most MaxEntries of the newest entries.
func (h *HistoryStore) Save(history []string) error {
	max := h.MaxEntries
	if max <= 0 {
		max = defaultMaxHistory
	}
	if len(history) > max {
		history = history[len(history)-max:]
	}

	file, err := os.Create(h.Path)
	if err != nil {
		return err
	}
	defer file.Close()

	for _, line := range history {
		if _, err := file.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	return nil
}

// Update adds or promotes domain to the most recent entry in history.
func (h *HistoryStore) Update(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}

	history := h.Load()
	updated := make([]string, 0, len(history)+1)
	for _, entry := range history {
		if entry != domain {
			updated = append(updated, entry)
		}
	}
	updated = append(updated, domain)
	return h.Save(updated)
}

// Remove deletes a domain entry from history if present.
func (h *HistoryStore) Remove(domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}

	history := h.Load()
	updated := make([]string, 0, len(history))
	for _, entry := range history {
		if entry != domain {
			updated = append(updated, entry)
		}
	}
	return h.Save(updated)
}
