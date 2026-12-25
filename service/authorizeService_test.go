package service

import (
	"testing"

	"github.com/wingfeng/idx-oauth2/model"
	"github.com/wingfeng/idx-oauth2/repo"
)

func TestRevokeByPrincipal(t *testing.T) {
	authRepo := repo.NewInMemoryAuthorizeRepository()
	srv := &DefaultAuthorizeService{repo: authRepo}
	authRepo.Save(&model.Authorization{Id: "1", PrincipalName: "alice", ClientId: "client_a"})
	authRepo.Save(&model.Authorization{Id: "2", PrincipalName: "alice", ClientId: "client_a"})
	authRepo.Save(&model.Authorization{Id: "3", PrincipalName: "alice", ClientId: "client_b"})
	authRepo.Save(&model.Authorization{Id: "4", PrincipalName: "bob", ClientId: "client_a"})

	if revoked := srv.RevokeByPrincipal("alice", "client_a"); revoked != 2 {
		t.Fatalf("expected 2 authorizations revoked, got %d", revoked)
	}
	remaining := authRepo.GetAuthorizationsByPrincipal("alice", "")
	if len(remaining) != 1 || remaining[0].ClientId != "client_b" {
		t.Fatalf("unexpected remaining authorizations of alice: %v", remaining)
	}
	if len(authRepo.GetAuthorizationsByPrincipal("bob", "")) != 1 {
		t.Fatal("authorizations of other principals should not be revoked")
	}

	if revoked := srv.RevokeByPrincipal("alice", ""); revoked != 1 {
		t.Fatalf("expected 1 authorization revoked without client filter, got %d", revoked)
	}
	if len(authRepo.GetAuthorizationsByPrincipal("alice", "")) != 0 {
		t.Fatal("authorizations of alice should be removed")
	}
}
