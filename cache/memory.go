package cache

import (
	"container/list"
	"sync"
	"time"
)

// Memory 是基于 LRU 淘汰的进程内缓存实现，适用于单实例部署。
type Memory struct {
	mu     sync.Mutex
	size   int
	lru    *list.List
	items  map[string]*list.Element
	hits   int64
	misses int64
	evicts int64
}

type record struct {
	key      string
	value    []byte
	expireAt time.Time
}

// NewMemory 创建容量为 size 的内存缓存，size 小于等于 0 时使用 1024。
func NewMemory(size int) *Memory {
	if size <= 0 {
		size = 1024
	}
	return &Memory{
		size:  size,
		lru:   list.New(),
		items: make(map[string]*list.Element, size),
	}
}

func (m *Memory) Get(key string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	el, ok := m.items[key]
	if !ok {
		m.misses++
		return nil, false
	}
	r := el.Value.(*record)
	if !r.expireAt.IsZero() && time.Now().After(r.expireAt) {
		m.removeElement(el)
		m.misses++
		return nil, false
	}
	m.lru.MoveToFront(el)
	m.hits++
	return r.value, true
}

func (m *Memory) Set(key string, value []byte, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	expireAt := time.Now().Add(ttl)
	if el, ok := m.items[key]; ok {
		r := el.Value.(*record)
		r.value = value
		r.expireAt = expireAt
		m.lru.MoveToFront(el)
		return
	}
	m.items[key] = m.lru.PushFront(&record{key: key, value: value, expireAt: expireAt})
	for m.lru.Len() > m.size {
		if back := m.lru.Back(); back != nil {
			m.removeElement(back)
			m.evicts++
		}
	}
}

func (m *Memory) Delete(keys ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range keys {
		if el, ok := m.items[key]; ok {
			m.removeElement(el)
		}
	}
}

func (m *Memory) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Stats{Hits: m.hits, Misses: m.misses, Evicts: m.evicts}
}

// Len 返回当前缓存的键数量，主要用于测试与观测。
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lru.Len()
}

func (m *Memory) removeElement(el *list.Element) {
	m.lru.Remove(el)
	delete(m.items, el.Value.(*record).key)
}
