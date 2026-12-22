package httpx

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// Annotation tag names | 注解标签名
const (
	TagSaCheckLogin      = "sa_check_login"
	TagSaCheckRole       = "sa_check_role"
	TagSaCheckPermission = "sa_check_permission"
	TagSaCheckDisable    = "sa_check_disable"
	TagSaIgnore          = "sa_ignore"
	// TagSaMode is the tag key that combines the two sets: mode=AND|OR (alias combine=)
	// TagSaMode 是权限组与角色组的组合运算标签键：mode=AND|OR（亦支持 combine=）
	TagSaMode = "mode"
)

// Annotation lists the checks of one handler. Within CheckRole or
// CheckPermission any one entry is enough; PermissionAndRoleOperation combines
// the two results, and when empty each configured list must pass.
// Annotation 描述一个处理器的校验项。CheckRole、CheckPermission 组内任一即可；
// PermissionAndRoleOperation 决定两组结果如何组合，为空时每个已配置的组都必须通过。
type Annotation struct {
	CheckLogin                 bool                            `json:"checkLogin"`
	CheckRole                  []string                        `json:"checkRole"`
	CheckPermission            []string                        `json:"checkPermission"`
	CheckDisable               bool                            `json:"checkDisable"`
	Ignore                     bool                            `json:"ignore"`
	PermissionAndRoleOperation core.PermissionAndRoleOperation `json:"permissionAndRoleOperation"`
}

// ParseTag parses a comma-separated struct tag | 解析逗号分隔的结构体标签
func ParseTag(tag string) *Annotation {
	ann := &Annotation{}
	for part := range strings.SplitSeq(tag, ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch key {
		case TagSaCheckLogin, "login":
			ann.CheckLogin = true
		case TagSaCheckRole, "role":
			if value != "" {
				ann.CheckRole = strings.Split(value, "|")
			}
		case TagSaCheckPermission, "permission":
			if value != "" {
				ann.CheckPermission = strings.Split(value, "|")
			}
		case TagSaCheckDisable, "disable":
			ann.CheckDisable = true
		case TagSaIgnore, "ignore":
			ann.Ignore = true
		case TagSaMode, "combine":
			// Validate rejects unknown values | 非法值由 Validate 拒绝
			ann.PermissionAndRoleOperation = core.PermissionAndRoleOperation(strings.ToUpper(strings.TrimSpace(value)))
		}
	}
	return ann
}

// Validate reports why the annotation is inconsistent, or nil. Ignore alone is
// valid. AND and OR need both lists and exclude CheckDisable. Without an
// operation at most one of login, disable and the permission/role lists is set.
// Validate 返回注解自相矛盾的原因，一致时返回 nil。单独的 Ignore 合法；AND、OR 需要两组都非空且不能带
// CheckDisable；不指定运算时，登录、封禁、权限/角色三类最多设置一类。
func (a *Annotation) Validate() error {
	if a == nil {
		return errors.New("annotation is nil")
	}
	if a.Ignore {
		return nil
	}
	permissions, roles := trimNonEmpty(a.CheckPermission), trimNonEmpty(a.CheckRole)
	if op := a.PermissionAndRoleOperation; op != "" {
		switch {
		case !op.IsValid():
			return fmt.Errorf("unknown operation %q", op)
		case len(permissions) == 0 || len(roles) == 0:
			return fmt.Errorf("%s requires both permissions and roles", op)
		case a.CheckDisable:
			return fmt.Errorf("%s cannot be combined with CheckDisable", op)
		}
		return nil
	}
	categories := 0
	for _, set := range []bool{a.CheckLogin, len(permissions) > 0 || len(roles) > 0, a.CheckDisable} {
		if set {
			categories++
		}
	}
	if categories > 1 {
		return errors.New("login, disable and permission/role checks cannot be combined")
	}
	return nil
}

// Check enforces ann. A nil ann only requires a signed-in caller, and Ignore
// lets everyone through.
// Check 执行 ann 的校验。ann 为 nil 时只要求已登录；Ignore 直接放行。
func Check(rc adapter.RequestContext, mgr *core.Manager, ann *Annotation) Decision {
	if ann != nil && ann.Ignore {
		return allow("")
	}
	d := Authenticate(rc, mgr)
	if !d.Allow || ann == nil {
		return d
	}
	ctx := rc.Context()
	if ann.CheckDisable && mgr.IsDisable(ctx, d.LoginID) {
		return Deny(core.NewAccountDisabledError(d.LoginID))
	}

	permissions, roles := trimNonEmpty(ann.CheckPermission), trimNonEmpty(ann.CheckRole)
	permissionOK := len(permissions) == 0 || mgr.HasPermissionsOr(ctx, d.LoginID, permissions)
	roleOK := len(roles) == 0 || slices.ContainsFunc(roles, func(role string) bool {
		return mgr.HasRole(ctx, d.LoginID, role)
	})

	switch op := ann.PermissionAndRoleOperation; op {
	case core.PermissionAndRoleOperationAND, core.PermissionAndRoleOperationOR:
		if len(permissions) == 0 || len(roles) == 0 {
			return Deny(core.NewInvalidAnnotationError(string(op) + " requires both permissions and roles"))
		}
		passed := permissionOK && roleOK
		if op == core.PermissionAndRoleOperationOR {
			passed = permissionOK || roleOK
		}
		if !passed {
			return Deny(core.NewPermissionRoleCombineError(string(op), permissions, roles))
		}
	default:
		if !permissionOK {
			return Deny(core.NewPermissionDeniedError(strings.Join(permissions, ",")))
		}
		if !roleOK {
			return Deny(core.NewRoleDeniedError(strings.Join(roles, ",")))
		}
	}
	return d
}

// trimNonEmpty drops blank entries, so that splitting on "|" cannot produce an
// empty permission.
// trimNonEmpty 去掉空白项，避免按 "|" 切分产生空权限。
func trimNonEmpty(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
