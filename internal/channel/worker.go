// worker.go 会话面：chat.generate 的一次性实现。
//
// 管线：协议请求 →（模型/账号校验）→ 内层 OpenAI Chat 请求体 → gm.Client.ChatStream
// （翻 v1internal 信封 + 端点轮换 + 空闲看门狗）→ gm.NewStream（v1internal SSE →
// OpenAI SSE 文本流）→ ParseStream（OpenAI SSE → 统一事件 emit）。
package channel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"wild-work3/gemini-ext/internal/gm"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// generate 是 chat.generate 的实现。
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请求体解析失败: %v", err)
	}

	// 陷阱 20：渠道配置在 req.ChannelConfig 里；mergeConfig 用内嵌覆盖外层 config.json。
	cfg := channelConfig(raw)
	cfg = mergeConfig(cfg, gm.ParseConfig(req.ChannelConfig))

	// 模型归属校验：剥可选 gemini/ 前缀（core 渠道路由①级会下发裸名，陷阱 14 同源）。
	model, merr := gm.UpstreamModel(req.Model)
	if merr != nil {
		return nil, errf(errkind.ModelBlocked, errkind.ScopeModel, "%s", merr.Error())
	}

	a, aerr := d.findAccount(req.AccountUID)
	if aerr != nil {
		return nil, errf(errkind.NotFound, errkind.ScopeAccount, "未找到账号 %s（请先登录）", req.AccountUID)
	}

	// access token 到期自动续期（Google 会轮换 refresh_token，续期后必须紧跟落盘）。
	client := d.client(cfg)
	if a.Expired() && a.RefreshToken != "" {
		if rerr := client.RefreshToken(a); rerr != nil {
			return nil, errf(errkind.SessionDead, errkind.ScopeAccount, "凭据续期失败: %v", rerr)
		}
		_ = a.SaveAtomic()
	}

	body, err := buildUpstreamBody(&req, model)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "构造上游请求失败: %v", err)
	}

	start := time.Now()
	rc, status, respBody, err := client.ChatStream(ctx, a, body)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			d.recordChat(a, req.Model, false, errkind.Cancel, nil, 0, time.Since(start))
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		kind := errkind.Server
		var ae *gm.AuthError
		if errors.As(err, &ae) && ae.Kind != "" {
			kind = ae.Kind
		}
		d.recordChat(a, req.Model, false, kind, nil, 0, time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "上游请求失败: %v", err)
	}

	// 陷阱 21：先判 rc == nil 再 defer rc.Close() —— 非 200 时 rc 为 nil。
	if rc == nil {
		kind := gm.Classify(status, string(respBody))
		if kind == "" {
			kind = errkind.Server
		}
		d.recordChat(a, req.Model, false, kind, nil, 0, time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "上游返回 %d: %s", status, truncateForMsg(respBody))
	}
	defer rc.Close()

	// 首字耗时：第一条增量事件的时间（reasoning 也算首字）。
	var firstMs int64
	wrapped := func(ev string, payload any) error {
		if firstMs == 0 && (ev == "text.delta" || ev == "reasoning.delta" || ev == "tool_call.delta") {
			firstMs = time.Since(start).Milliseconds()
		}
		return emit(ev, payload)
	}

	// gm.Client.ChatStream 返回的 rc 是 v1internal SSE（已包空闲看门狗），
	// 先转 OpenAI Chat SSE 文本流，再按 OpenAI 帧解析成统一事件。
	usage, finish, perr := parseOpenAIStream(gm.NewStream(rc, req.Model), wrapped)
	if perr != nil {
		if errors.Is(perr, context.Canceled) || errors.Is(perr, context.DeadlineExceeded) || ctx.Err() != nil {
			d.recordChat(a, req.Model, false, errkind.Cancel, usage, int(firstMs), time.Since(start))
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		kind := errkind.Server
		var ge *gm.StreamError
		if errors.As(perr, &ge) && ge.Kind != "" {
			kind = ge.Kind
		}
		if errors.Is(perr, gm.ErrIdleTimeout) {
			kind = errkind.IdleTimeout
		}
		d.recordChat(a, req.Model, false, kind, usage, int(firstMs), time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "流式读取失败: %v", perr)
	}

	if finish == "" {
		finish = "stop"
	}
	_ = emit("finish_reason", map[string]any{"reason": finish})
	if usage == nil {
		usage = &chat.Usage{}
	}
	usage.FirstTokenMs = firstMs
	usage.TimeMs = time.Since(start).Milliseconds()
	_ = emit("usage", usage)
	_ = emit("completed", map[string]any{})
	d.recordChat(a, req.Model, true, "", usage, int(firstMs), time.Since(start))
	return mustJSON(usage), nil
}

// buildUpstreamBody 把协议请求拼成内层 OpenAI Chat 请求体（gm 信封层再做 v1internal 翻译）。
func buildUpstreamBody(req *chat.GenerateRequest, model string) ([]byte, error) {
	m := map[string]any{}
	if len(req.Extra) > 0 {
		_ = json.Unmarshal(req.Extra, &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	// 协议层字段不下发上游。
	delete(m, "channel_config")
	delete(m, "account_uid")
	delete(m, "conversation_id")

	m["model"] = model
	m["messages"] = req.Messages
	m["stream"] = true
	if len(req.Tools) > 0 {
		m["tools"] = req.Tools
	}
	if req.ToolChoice != nil {
		m["tool_choice"] = req.ToolChoice
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil {
		m["max_tokens"] = *req.MaxTokens
	}
	// 思考档位：协议层的 reasoning_effort 直通（信封层 tierOf 会归一到档位后缀）。
	if req.ReasoningEffort != "" {
		m["reasoning_effort"] = req.ReasoningEffort
	}
	if req.Thinking {
		m["thinking"] = true
	}
	return json.Marshal(m)
}

// truncateForMsg 把错误正文截到可读长度（避免日志/错误框塞进整个 HTML）。
func truncateForMsg(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		return s[:400]
	}
	return s
}

// recordChat 写入一条会话统计（fail-open；未上报 token 记 -1，W3-22 口径）。
func (d *Daemon) recordChat(a *gm.Auth, model string, ok bool, kind errkind.Kind, usage *chat.Usage, firstTokenMs int, dtime time.Duration) {
	if d.stat == nil {
		return
	}
	rec := stat.Record{Kind: "chat", OK: ok, Channel: PluginID, Model: model,
		TimeMs: int(dtime.Milliseconds())}
	if a != nil {
		rec.Account = a.UID
		rec.Region = gm.AuthPrefix
	}
	if kind != "" {
		rec.ErrKind = string(kind)
	}
	if usage == nil {
		rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens = -1, -1, -1
	} else {
		rec.PromptTokens = usage.PromptTokens
		rec.CompletionTokens = usage.CompletionTokens
		rec.TotalTokens = usage.TotalTokens
		rec.PromptReported = usage.PromptReported
		rec.CompletionReported = usage.CompletionReported
		rec.TotalReported = usage.TotalReported
		if usage.Cache != nil {
			rec.CachedTokens = usage.Cache.Cached
			rec.CachedReported = usage.Cache.CachedReported
		}
	}
	rec.FirstTokenMs = firstTokenMs
	if rec.FirstTokenMs == 0 && usage != nil && usage.FirstTokenMs > 0 {
		rec.FirstTokenMs = int(usage.FirstTokenMs)
	}
	d.stat.Append(rec)
}

// ---------------------------------------------------------------------------
// OpenAI SSE → 统一事件解析（照 kilo-ext/internal/kilo/sse.go 形态改写；
// gm.NewStream 已把 v1internal SSE 转成标准 OpenAI Chat SSE 文本流）
// ---------------------------------------------------------------------------

// parseOpenAIStream 解析 OpenAI SSE，逐帧 emit 增量事件；返回末帧 usage 与 finish_reason。
func parseOpenAIStream(r io.Reader, emit func(string, any) error) (*chat.Usage, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)

	var usage *chat.Usage
	var finish string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			break
		}
		var ch oaChunk
		if err := json.Unmarshal([]byte(payload), &ch); err != nil {
			continue
		}
		if ch.Error != nil && ch.Error.Message != "" {
			kind := gm.Classify(ch.Error.Status, ch.Error.Message)
			if kind == "" {
				kind = errkind.Server
			}
			return usage, finish, &gm.StreamError{Kind: kind, Msg: ch.Error.Message, Status: ch.Error.Status}
		}
		if ch.Usage != nil {
			u := &chat.Usage{
				PromptTokens:     ch.Usage.PromptTokens,
				CompletionTokens: ch.Usage.CompletionTokens,
				TotalTokens:      ch.Usage.TotalTokens,
			}
			derived := u.TotalTokens == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0)
			if derived {
				u.TotalTokens = u.PromptTokens + u.CompletionTokens
			}
			if ch.Usage.PromptTokensDetails != nil {
				u.Cache = &chat.CacheUsage{
					Cached:         ch.Usage.PromptTokensDetails.CachedTokens,
					CachedReported: true,
				}
			}
			// 来源标记（W3-34）：值来自上游同一 usageMetadata 对象；本地相加的 total 不算实报。
			u.MarkReported()
			if derived {
				u.TotalReported = false
			}
			usage = u
		}
		for _, c := range ch.Choices {
			if s := c.Delta.ReasoningContent; s != "" {
				if err := emit("reasoning.delta", map[string]any{"content": s}); err != nil {
					return usage, finish, err
				}
			}
			if s := c.Delta.Content; s != "" {
				if err := emit("text.delta", map[string]any{"content": s}); err != nil {
					return usage, finish, err
				}
			}
			for _, tc := range c.Delta.ToolCalls {
				ev := map[string]any{"index": float64(tc.Index)}
				if tc.ID != "" {
					ev["id"] = tc.ID
				}
				if tc.Type != "" {
					ev["type"] = tc.Type
				}
				if tc.Function.Name != "" {
					ev["name"] = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					ev["arguments_fragment"] = tc.Function.Arguments
				}
				if err := emit("tool_call.delta", ev); err != nil {
					return usage, finish, err
				}
			}
			if c.FinishReason != "" {
				finish = c.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, gm.ErrIdleTimeout) {
			return usage, finish, gm.ErrIdleTimeout
		}
		return usage, finish, &gm.StreamError{Kind: errkind.Truncated, Msg: "流读取中断: " + err.Error()}
	}
	return usage, finish, nil
}

// oaChunk 是 OpenAI SSE 一帧（只取本渠道用到的字段）。
type oaChunk struct {
	Error   *oaError   `json:"error"`
	Choices []oaChoice `json:"choices"`
	Usage   *oaUsage   `json:"usage"`
}

type oaError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Status  int    `json:"status"`
}

type oaChoice struct {
	Delta        oaDelta `json:"delta"`
	FinishReason string  `json:"finish_reason"`
}

type oaDelta struct {
	Content          string   `json:"content"`
	ReasoningContent string   `json:"reasoning_content"`
	ToolCalls        []oaTool `json:"tool_calls"`
}

type oaTool struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type oaUsage struct {
	PromptTokens        int `json:"prompt_tokens"`
	CompletionTokens    int `json:"completion_tokens"`
	TotalTokens         int `json:"total_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}
