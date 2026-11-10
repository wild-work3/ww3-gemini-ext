// config.go 渠道配置（channel_config）与模型前缀校验。
package gm

import (
	"encoding/json"
	"strings"
	"time"
)

// DefaultBase 无（本渠道上游是两套固定主机，见 constants.go；base_url 覆盖两套）。
const emptyBase = ""

// DefaultTimeoutSeconds 是 config.schema 里 timeout 的默认值（秒）。
const DefaultTimeoutSeconds = 300

// Config 是 channel_config 里与 gemini 相关的配置项。
type Config struct {
	Proxy        string `json:"proxy,omitempty"`
	Timeout      int    `json:"timeout,omitempty"`   // 秒；0 表示默认
	BaseURL      string `json:"base_url,omitempty"`  // 覆盖**全部**上游端点（联调/mock 用）
	ClientID     string `json:"client_id,omitempty"` // 显式 OAuth 客户端凭据（最高优先级）
	ClientSecret string `json:"client_secret,omitempty"`
}

// ParseConfig 尽力解析渠道配置；空/非法时返回零值（不报错，交由调用方决定）。
func ParseConfig(raw json.RawMessage) Config {
	var c Config
	if len(raw) == 0 {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

// Base 返回上游基址覆盖（去掉尾部斜杠；空 = 未覆盖，走默认双主机轮换）。
func (c Config) Base() string {
	s := strings.TrimSpace(c.BaseURL)
	if s == "" {
		return emptyBase
	}
	return strings.TrimRight(s, "/")
}

// TimeoutDur 返回非流式请求总超时；未配置时回落 requestTimeout。
func (c Config) TimeoutDur() time.Duration {
	if c.Timeout > 0 {
		return time.Duration(c.Timeout) * time.Second
	}
	return requestTimeout
}

// ChannelName 渠道标识（模型前缀路由 / stats 的单一来源；== Kind）。
// 注意：唯一声明在 config.go，auth.go 通过本文件引用，勿重复声明。
const ChannelName = Kind

// AuthPrefix 凭据文件名前缀（`<data>/auths/gemini-<uid>.json`）。
const AuthPrefix = ChannelName

// PrefixModel 给模型 ID 加渠道前缀（models.list 展示用，幂等）。
func PrefixModel(id string) string {
	if id == "" {
		return id
	}
	if strings.HasPrefix(id, ChannelName+"/") {
		return id
	}
	return ChannelName + "/" + id
}

// foreignPrefixes 是其它 ww3 渠道的模型命名空间前缀（**不含 gemini 自己**）。
//
// 为什么需要这张表而不是「任何非 gemini 前缀都拒绝」：上游自身的模型 ID 常常带
// 斜杠（`anthropic/claude-sonnet-4`），首段并不是渠道名，一律当外渠道前缀会把
// 合法模型打成 ModelBlocked。
var foreignPrefixes = map[string]bool{
	"oczen": true, "cline": true, "raccoon": true, "workbuddy": true,
	"workbuddyai": true, "qoder": true, "qwenwork": true, "traework": true,
	"glm": true, "minimax": true, "loomy": true, "monkeycode": true,
	"lobsterai": true, "zcode": true, "kilo": true, "codearts": true,
	"officeace": true, "custom-api": true,
}

// UpstreamModel 剥掉本渠道前缀并校验归属，返回真正发给上游的模型 ID。
//
// ⚠️ W3-24：core 渠道路由①级命中（渠道 ID == 前缀）时会**剥掉前缀下发裸名**，
// 故这里**必须同时接受** `gemini/x` 与裸名 `x` —— 只认带前缀形态会让全渠道模型被误杀。
//
//   - 裸名（无 "/"）：原样返回（CLI 直调）；
//   - 首段 == gemini：剥掉（空则报错）；
//   - 首段 ∈ foreignPrefixes：ModelBlocked（其它渠道的命名空间）；
//   - 其余：原样透传（上游自己的命名空间；本渠道校验在 buildInternalBody 里做）。
func UpstreamModel(full string) (string, error) {
	m := strings.TrimSpace(full)
	if m == "" {
		return "", errText("请求缺 model 字段")
	}
	i := strings.Index(m, "/")
	if i < 0 {
		return m, nil
	}
	pfx := m[:i]
	if pfx == ChannelName {
		m = strings.TrimSpace(m[i+1:])
		if m == "" {
			return "", errText("模型名为空")
		}
		return m, nil
	}
	if foreignPrefixes[pfx] {
		return "", errText("模型 " + full + " 属于 " + pfx + " 命名空间，不属于本渠道（" + ChannelName + "）")
	}
	// 首段不是渠道名 ⇒ 是上游自己的命名空间，原样透传。
	return m, nil
}

// errText 是极简错误类型（避免为一个字符串引入 fmt 依赖）。
type errText string

func (e errText) Error() string { return string(e) }
