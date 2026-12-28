package pe

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

type errReaderAt struct{ err error }

func (e errReaderAt) ReadAt(_ []byte, _ int64) (int, error) { return 0, e.err }

func TestReaderWrapperCopyRangeAndCopyNPropagateErrors(t *testing.T) {
	t.Run("CopyRange returns CopyN read error", func(t *testing.T) {
		sentinel := errors.New("read failed")
		rw := NewReaderWrapper(errReaderAt{err: sentinel})
		var dst bytes.Buffer
		if err := rw.CopyRange(context.Background(), &dst, 0, 16); !errors.Is(err, sentinel) {
			t.Fatalf("CopyRange: expected %v, got %v", sentinel, err)
		}
	})

	t.Run("CopyN returns ctx.Err on cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var dst bytes.Buffer
		_, err := CopyN(ctx, &dst, bytes.NewReader(make([]byte, 64)), 64)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("CopyN canceled: expected context.Canceled, got %v", err)
		}
	})
}
