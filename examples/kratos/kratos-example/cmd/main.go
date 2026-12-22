package main

import (
	"context"
	"fmt"
	"github.com/go-kratos/kratos/v2"
	"github.com/go-kratos/kratos/v2/transport/http"
	v1 "github.com/sa-tokens/sa-token-go/examples/kratos/kratos-example/api/helloworld/v1"
	"github.com/sa-tokens/sa-token-go/core"
	sakratos "github.com/sa-tokens/sa-token-go/integrations/kratos"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

var (
	Name string
)

type server struct {
	v1.UnimplementedUserServer
}

func (s server) GetUserInfo(ctx context.Context, request *v1.GetUserInfoRequest) (*v1.GetUserInfoReply, error) {
	fmt.Println("==============GetUserInfo==============")
	fmt.Printf("tokenFromCtx=%s\n", sakratos.GetTokenFromCtx(ctx))

	return &v1.GetUserInfoReply{}, nil
}

func (s server) Login(ctx context.Context, request *v1.LoginRequest) (*v1.LoginReply, error) {
	tokenInfo, _ := stputil.Login(request.LoginId)

	return &v1.LoginReply{
		Token: tokenInfo,
	}, nil
}

func main() {
	// 初始化管理器 | Initialize manager
	manager, err := core.NewBuilder().
		Storage(memory.NewStorage()).
		Build()
	if err != nil {
		panic(err)
	}
	// 创建 sa-token 中间件 | Create sa-token plugin
	saPlugin := sakratos.NewPlugin(manager)
	stputil.SetManager(manager)

	// 配置路由规则
	saPlugin.
		// 跳过公开路由
		Skip(v1.OperationUserLogin).
		// 用户信息需要登录
		ExactMatcher(v1.OperationUserGetUserInfo).RequireLogin().RequirePermission("user:some:info").Build()

	httpSrv := http.NewServer(
		http.Address(":8000"),
		http.Middleware(
			// 先提取 token 并写入 context，再进入规则鉴权中间件
			saPlugin.TokenInterceptor(),
			saPlugin.Server(),
		),
	)
	s := &server{}
	v1.RegisterUserHTTPServer(httpSrv, s)
	app := kratos.New(
		kratos.Name(Name),
		kratos.Server(
			httpSrv,
		),
	)
	fmt.Println("Server running on port 8000")

	if err := app.Run(); err != nil {
		panic(err)
	}
}
