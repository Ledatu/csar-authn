package handler

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/ledatu/csar-authn/internal/session"
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-authn/internal/store/mock"
)

type callerTestStore struct {
	*mock.Store
}

func callerOwnerHarness(t *testing.T) (*testHarness, *callerTestStore, *http.Cookie) {
	t.Helper()
	th := newTestHarness(t)
	th.handler.mutationOrigins = []string{"https://console.example.test"}
	st := &callerTestStore{Store: th.store}
	th.handler.store = st
	th.store.SeedUser(&store.User{ID: testUserID})
	th.handler.sessMgr = session.NewSessionManager(st, slog.Default(), time.Hour, time.Hour, time.Minute)
	sess, err := th.handler.sessMgr.Create(context.Background(), testUserID, "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return th, st, &http.Cookie{Name: "session", Value: sess.ID}
}
