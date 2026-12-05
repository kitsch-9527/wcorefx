//go:build windows

package winapi

import (
	"errors"
	"testing"
)

func TestBufferQuery_ImmediateSuccess(t *testing.T) {
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		copy(buf, "hello")
		return 5, nil
	})
	got, err := BufferQuery(strategy)
	if err != nil {
		t.Fatalf("BufferQuery failed: %v", err)
	}
	if string(got) != "hello" {
		t.Errorf("got %q, want %q", string(got), "hello")
	}
}

func TestBufferQuery_EmptyResult(t *testing.T) {
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		return 0, nil
	})
	got, err := BufferQuery(strategy)
	if err != nil {
		t.Fatalf("BufferQuery failed: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got len %d, want 0", len(got))
	}
}

func TestBufferQuery_OneRetry(t *testing.T) {
	var calls int
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		calls++
		if calls == 1 {
			return 0, &ErrInsufficientBuffer{Size: 64}
		}
		copy(buf, "after grow")
		return 10, nil
	})
	got, err := BufferQuery(strategy)
	if err != nil {
		t.Fatalf("BufferQuery failed: %v", err)
	}
	if calls != 2 {
		t.Errorf("expected 2 calls, got %d", calls)
	}
	if string(got) != "after grow" {
		t.Errorf("got %q, want %q", string(got), "after grow")
	}
}

func TestBufferQuery_MaxRetriesExceeded(t *testing.T) {
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		return 0, &ErrInsufficientBuffer{}
	})
	_, err := BufferQuery(strategy)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "query with a growing buffer: the call did not accept a buffer of any size" {
		t.Errorf("got %q, want %q", err.Error(), "query with a growing buffer: the call did not accept a buffer of any size")
	}
}

func TestBufferQuery_NonRetryableError(t *testing.T) {
	want := errors.New("access denied")
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		return 0, want
	})
	_, err := BufferQuery(strategy)
	if !errors.Is(err, want) {
		t.Errorf("got %v, want %v", err, want)
	}
}

func TestBufferQuery_LargeBufferHint(t *testing.T) {
	var bufSizes []int
	strategy := FuncStrategy(func(buf []byte) (int, error) {
		bufSizes = append(bufSizes, len(buf))
		if len(buf) < 9000 {
			return 0, &ErrInsufficientBuffer{Size: 8192}
		}
		copy(buf, "ok")
		return 2, nil
	})
	got, err := BufferQuery(strategy)
	if err != nil {
		t.Fatalf("BufferQuery failed: %v", err)
	}
	if string(got) != "ok" {
		t.Errorf("got %q, want %q", string(got), "ok")
	}
}

func TestFuncStrategy_ImplementsInterface(t *testing.T) {
	var s BufferStrategy = FuncStrategy(func(buf []byte) (int, error) {
		return 0, nil
	})
	n, err := s.Fill(nil)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if n != 0 {
		t.Errorf("got %d, want 0", n)
	}
}
