package transport

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestExchangeStaggeredFastPrimarySkipsSecondary(t *testing.T) {
	var secondCalls atomic.Int32
	expected := &mDNS.Msg{}
	exchangers := []AsyncExchanger{
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			go callback(expected, nil)
		},
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			secondCalls.Add(1)
			go callback(&mDNS.Msg{}, nil)
		},
	}

	done := make(chan struct{})
	var got *mDNS.Msg
	var gotErr error
	ExchangeStaggered(context.Background(), exchangers, 80*time.Millisecond, nil, func(resp *mDNS.Msg, err error) {
		got, gotErr = resp, err
		close(done)
	})
	<-done
	require.NoError(t, gotErr)
	require.Same(t, expected, got)

	time.Sleep(120 * time.Millisecond)
	require.Equal(t, int32(0), secondCalls.Load())
}

func TestExchangeStaggeredHungPrimaryPromotesSecondary(t *testing.T) {
	var firstCanceled atomic.Bool
	expected := &mDNS.Msg{}
	exchangers := []AsyncExchanger{
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			go func() {
				<-ctx.Done()
				firstCanceled.Store(true)
				callback(nil, ctx.Err())
			}()
		},
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			go callback(expected, nil)
		},
	}

	start := time.Now()
	done := make(chan struct{})
	var got *mDNS.Msg
	var gotErr error
	ExchangeStaggered(context.Background(), exchangers, 30*time.Millisecond, nil, func(resp *mDNS.Msg, err error) {
		got, gotErr = resp, err
		close(done)
	})
	<-done
	elapsed := time.Since(start)
	require.NoError(t, gotErr)
	require.Same(t, expected, got)
	require.GreaterOrEqual(t, elapsed, 20*time.Millisecond)

	require.Eventually(t, func() bool {
		return firstCanceled.Load()
	}, time.Second, 10*time.Millisecond)
}

func TestExchangeStaggeredPrimaryErrorStartsSecondaryImmediately(t *testing.T) {
	expected := &mDNS.Msg{}
	exchangers := []AsyncExchanger{
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			go callback(nil, errors.New("connection refused"))
		},
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			go callback(expected, nil)
		},
	}

	start := time.Now()
	done := make(chan struct{})
	var got *mDNS.Msg
	var gotErr error
	ExchangeStaggered(context.Background(), exchangers, 2*time.Second, nil, func(resp *mDNS.Msg, err error) {
		got, gotErr = resp, err
		close(done)
	})
	<-done
	require.NoError(t, gotErr)
	require.Same(t, expected, got)
	require.Less(t, time.Since(start), 300*time.Millisecond)
}

func TestExchangeStaggeredSyncCallbackAndAllFail(t *testing.T) {
	exchangers := []AsyncExchanger{
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			callback(nil, errors.New("err1"))
		},
		func(ctx context.Context, callback func(*mDNS.Msg, error)) {
			callback(nil, errors.New("err2"))
		},
	}

	done := make(chan struct{})
	var gotErr error
	ExchangeStaggered(context.Background(), exchangers, time.Second, nil, func(_ *mDNS.Msg, err error) {
		gotErr = err
		close(done)
	})
	<-done
	require.Error(t, gotErr)
	require.Contains(t, gotErr.Error(), "err1")
	require.Contains(t, gotErr.Error(), "err2")
}
