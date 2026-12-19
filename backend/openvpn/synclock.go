package openvpn

import (
	"context"
	"sync"
)

// syncLock is a mutex whose waiters can give up when their context ends or
// the backend shuts down. The zero value is unlocked. It serialises the
// operations that change users, processes or accounting, so a stop and the
// start that follows are never interleaved with another caller.
type syncLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *syncLock) sem() chan struct{} {
	l.once.Do(func() { l.ch = make(chan struct{}, 1) })
	return l.ch
}

// LockContext takes the lock, or gives up with ctx's error, or with closed
// when that channel closes, whichever comes first.
func (l *syncLock) LockContext(ctx context.Context, closed <-chan struct{}) error {
	select {
	case l.sem() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-closed:
		return errBackendClosed
	}
}

func (l *syncLock) Lock() { l.sem() <- struct{}{} }

func (l *syncLock) Unlock() {
	select {
	case <-l.sem():
	default:
		panic("openvpn: unlock of an unlocked syncLock")
	}
}
