// Package channel 是 gemini-ext（Gemini Code Assist 渠道）插件的实现：
// 控制面 + 会话面同一份方法表。
//
// 运行形态（与 kilo-ext / lobsterai-ext 一致）：`call` 一次性（core 一律用这个）
// 与 `stdio` 常连（自测/调试）；无常驻进程。
//
// 本渠道是 loopback_callback 登录范式：单账号或多账号均可（一插件多账号），
// 凭据落 <data>/auths/gemini-<uid>.json，token 绝不过 IPC（W3-07）。
package channel

import (
	"encoding/json"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/jsonl"
)

// Raw 是协议层的 JSON 载荷。
type Raw = jsonl.RawMessage

// Err 是协议层的错误对象。
type Err = jsonl.ErrObj

// errf 构造协议错误。
func errf(kind errkind.Kind, scope errkind.Scope, format string, a ...any) *Err {
	return jsonl.Errorf(kind, scope, format, a...)
}

// mustJSON 序列化返回体（内部结构，失败即 bug）。
func mustJSON(v any) Raw {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// scopeOfKind 把错误类型映射到责任域（前端据此决定提示措辞）。
func scopeOfKind(k errkind.Kind) errkind.Scope {
	switch k {
	case errkind.HardCredit, errkind.SoftRate, errkind.SessionDead, errkind.Auth, errkind.AccountFault:
		return errkind.ScopeAccount
	case errkind.NotFound, errkind.ModelBlocked, errkind.PromptTooLong:
		return errkind.ScopeModel
	case errkind.Server, errkind.ServerErr, errkind.WafBlock, errkind.Conn:
		return errkind.ScopeChannel
	default:
		return errkind.ScopeRequest
	}
}

// orDefault 空值兜底（s == "" 时用 def）。
func orDefault(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
