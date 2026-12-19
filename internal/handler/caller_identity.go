package handler

import (
	"github.com/ledatu/csar-authn/internal/store"
	"github.com/ledatu/csar-core/caller"
)

func sessionIdentity(sess *store.Session, user *store.User) *caller.Identity {
	owner := sess.UserID
	if sess.ImpersonatorUserID != nil {
		owner = *sess.ImpersonatorUserID
	}
	// Session.ID is the bearer cookie itself, so it must never become an audit
	// credential reference. Leave that reference absent until separately issued.
	return &caller.Identity{Version: caller.Version, CallerKind: caller.Human, CallerID: owner.String(), OwnerSubject: owner.String(),
		EffectiveSubject: user.ID.String(), CredentialKind: caller.Session, Assurance: caller.Verified}
}
