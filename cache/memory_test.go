package cache

import (
	"bytes"
	"testing"
	"time"
)

func TestMemorySetGet(t *testing.T) {
	m := NewMemory(4)
	m.Set("a", []byte("value"), time.Minute)
	if v, ok := m.Get("a"); !ok || !bytes.Equal(v, []byte("value")) {
		t.Fatalf("expect cached value, got %v %v", v, ok)
	}
	if _, ok := m.Get("missing"); ok {
		t.Fatal("expect miss for missing key")
	}
}

func TestMemoryExpire(t *testing.T) {
	m := NewMemory(4)
	m.Set("a", []byte("value"), 20*time.Millisecond)
	time.Sleep(40 * time.Millisecond)
	if _, ok := m.Get("a"); ok {
		t.Fatal("expect expired key to be removed")
	}
	if m.Len() != 0 {
		t.Fatalf("expect expired key to be dropped, len=%d", m.Len())
	}
}

func TestMemoryEvictsLeastRecentlyUsed(t *testing.T) {
	m := NewMemory(2)
	m.Set("a", []byte("1"), time.Minute)
	m.Set("b", []byte("2"), time.Minute)
	m.Get("a")
	m.Set("c", []byte("3"), time.Minute)
	if _, ok := m.Get("b"); ok {
		t.Fatal("expect least recently used key to be evicted")
	}
	if _, ok := m.Get("a"); !ok {
		t.Fatal("expect recently used key to stay")
	}
}

func TestMemoryDelete(t *testing.T) {
	m := NewMemory(4)
	m.Set("a", []byte("1"), time.Minute)
	m.Set("b", []byte("2"), time.Minute)
	m.Delete("a", "missing")
	if _, ok := m.Get("a"); ok {
		t.Fatal("expect deleted key to be removed")
	}
	if _, ok := m.Get("b"); !ok {
		t.Fatal("expect other keys to stay")
	}
}

func TestMemoryStats(t *testing.T) {
	m := NewMemory(2)
	m.Set("a", []byte("1"), time.Minute)
	m.Get("a")
	m.Get("b")
	stats := m.Stats()
	if stats.Hits != 1 || stats.Misses != 1 {
		t.Fatalf("unexpected stats %+v", stats)
	}
}
