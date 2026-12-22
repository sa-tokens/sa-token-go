package svc

import (
	"log"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/examples/go-zero/go-zero-example/internal/config"
	sazero "github.com/sa-tokens/sa-token-go/integrations/go-zero"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

type ServiceContext struct {
	Config  config.Config
	Manager *core.Manager
	Plugin  *sazero.Plugin
}

func NewServiceContext(c config.Config) *ServiceContext {
	storage := memory.NewStorage()

	// 使用 Builder 初始化管理器 | Initialize manager with Builder
	manager, err := core.NewBuilder().
		Storage(storage).
		TokenName(c.TokenName).
		Timeout(c.TokenTimeout).
		Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}
	stputil.SetManager(manager)

	plugin := sazero.NewPlugin(manager)

	return &ServiceContext{
		Config:  c,
		Manager: manager,
		Plugin:  plugin,
	}
}
