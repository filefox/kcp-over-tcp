// The MIT License (MIT)
//
// Copyright (c) 2026 kot contributors
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package kcp

import (
	"sync"
	"time"
)

// Bucket is a minimal, zero-dependency thread-safe token bucket rate limiter
// using Go's monotonic clock. It replaces github.com/juju/ratelimit (LGPL-3.0)
// so all dependencies remain permissively licensed.
type Bucket struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	capacity float64
	tokens   float64
	last     time.Time
}

// NewBucketWithRate creates a token bucket filled to capacity that refills at
// rate tokens per second.
func NewBucketWithRate(rate float64, capacity int64) *Bucket {
	if capacity < 1 {
		capacity = 1
	}
	capF := float64(capacity)
	return &Bucket{
		rate:     rate,
		capacity: capF,
		tokens:   capF,
		last:     time.Now(),
	}
}

func (b *Bucket) refillLocked(now time.Time) {
	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		if b.rate > 0 {
			b.tokens += b.rate * dt
			if b.tokens > b.capacity {
				b.tokens = b.capacity
			}
		}
		b.last = now
	}
}

// Available returns the current token balance (negative when callers are waiting on debt).
func (b *Bucket) Available() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	b.refillLocked(time.Now())
	avail := int64(b.tokens)
	b.mu.Unlock()
	return avail
}

// TakeAvailable consumes up to count immediately available tokens without
// blocking and returns the number actually taken.
func (b *Bucket) TakeAvailable(count int64) int64 {
	if b == nil || count <= 0 {
		return 0
	}
	b.mu.Lock()
	b.refillLocked(time.Now())
	avail := int64(b.tokens)
	if avail <= 0 {
		b.mu.Unlock()
		return 0
	}
	if avail > count {
		avail = count
	}
	b.tokens -= float64(avail)
	b.mu.Unlock()
	return avail
}

// Wait reserves count tokens and sleeps until they are available.
func (b *Bucket) Wait(count int64) {
	if b == nil || count <= 0 {
		return
	}
	b.mu.Lock()
	now := time.Now()
	b.refillLocked(now)
	if b.rate <= 0 {
		b.mu.Unlock()
		return
	}
	b.tokens -= float64(count)
	var wait time.Duration
	if b.tokens < 0 {
		wait = time.Duration((-b.tokens / b.rate) * float64(time.Second))
	}
	b.mu.Unlock()
	if wait > 0 {
		t := time.NewTimer(wait)
		<-t.C
		t.Stop()
	}
}
