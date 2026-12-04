package ratelimit

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := New(3, time.Minute).WithClock(func() time.Time { return now })

	for i := range 3 {
		if !l.Allow("a") {
			t.Fatalf("event %d refused", i)
		}
	}
	if l.Allow("a") {
		t.Fatal("4th event allowed")
	}
	if !l.Exceeded("a") {
		t.Fatal("Exceeded = false at limit")
	}
	if !l.Allow("b") {
		t.Fatal("other key refused")
	}

	now = now.Add(59 * time.Second)
	if l.Allow("a") {
		t.Fatal("allowed before window passed")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") {
		t.Fatal("refused after window passed")
	}
}

func TestRecordCountsTowardsLimit(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := New(2, time.Hour).WithClock(func() time.Time { return now })
	l.Record("ip")
	if l.Exceeded("ip") {
		t.Fatal("exceeded after one")
	}
	l.Record("ip")
	if !l.Exceeded("ip") {
		t.Fatal("not exceeded after two")
	}
}

func TestIdleKeysAreDropped(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := New(1, time.Second).WithClock(func() time.Time { return now })
	for i := range 2000 {
		l.Allow(string(rune(i)))
		now = now.Add(time.Second)
	}
	if len(l.events) > 1100 {
		t.Fatalf("%d keys retained", len(l.events))
	}
}

func TestAllowAllIsAllOrNothing(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { return now }
	a := New(5, time.Minute).WithClock(clock)
	b := New(1, time.Minute).WithClock(clock)

	if !AllowAll(Check{a, "k"}, Check{b, "k"}) {
		t.Fatal("first request refused")
	}
	// b is full, so a must not be charged for the refused request.
	for range 3 {
		if AllowAll(Check{a, "k"}, Check{b, "k"}) {
			t.Fatal("allowed past b's limit")
		}
	}
	for i := range 4 {
		if !a.Allow("k") {
			t.Fatalf("a was charged by refused requests (refused at %d)", i)
		}
	}
}

func TestAllowAllNeverOvershootsConcurrently(t *testing.T) {
	a := New(10, time.Hour)
	b := New(10, time.Hour)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if AllowAll(Check{a, "k"}, Check{b, "k"}) {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 10 {
		t.Fatalf("allowed %d, want exactly 10", got)
	}
}

func TestKeyCountIsCapped(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := New(5, 24*time.Hour).WithClock(func() time.Time { return now }).WithMaxKeys(50)
	for i := range 10_000 {
		l.Record(fmt.Sprintf("k%d", i))
		l.Allow(fmt.Sprintf("a%d", i))
		if n := l.Len(); n > 50 {
			t.Fatalf("%d keys retained after %d inserts, cap 50", n, i)
		}
	}
	// Existing keys keep counting at the cap.
	l.Record("keep")
	for range 5 {
		l.Record("keep")
	}
	if !l.Exceeded("keep") {
		t.Fatal("tracked key not limited")
	}
}

func TestAllowAllRespectsKeyCap(t *testing.T) {
	a := New(5, time.Hour).WithMaxKeys(50)
	b := New(5, time.Hour).WithMaxKeys(50)
	for i := range 1_000 {
		k := fmt.Sprintf("k%d", i)
		AllowAll(Check{a, k}, Check{b, k})
		if a.Len() > 50 || b.Len() > 50 {
			t.Fatalf("keys retained after %d calls: a=%d b=%d, cap 50", i, a.Len(), b.Len())
		}
	}
}
