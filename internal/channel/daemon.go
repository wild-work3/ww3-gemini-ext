// daemon.go 控制面：config / auth（loopback）/ accounts / models / credits / stats。
//
// 登录链（W3-19/W3-20）：auth.begin 落流程 → 拉起分离的 login-worker 子进程
// （RunLoopback 监听回调端口）→ 立即返回 AuthURL；auth.status 轮询流程文件；
// auth.finish 是粘贴回调 URL 的兜底（跨机唯一通用解，R101）。
package channel

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"wild-work3/gemini-ext/internal/gm"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// PluginID 是插件 ID（模型命名空间前缀同为 gemini）。
const PluginID = gm.ChannelName

// Log 是插件进程级日志器（main 里初始化；nil 时静默）。
var Log *cli.Logger

// Manifest 返回插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "Gemini Code Assist（gemini）",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "Gemini", Config: map[string]any{}}},
		Version:         "1.0.1",
		Protocol:        meta.ProtocolRng{Min: 1, Max: 1},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"models.list", "config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh",
				"credits.get", "stats.get", "health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:  "gemini",
		Color: "#4285f4",
		Description: "Gemini Code Assist 渠道（OAuth loopback 登录）：v1internal 信封 + 逐字身份五头，" +
			"模型前缀 gemini，唯一模型 gemini-3.8-flash，思考档位走 reasoning_effort。",
	}
}

// Daemon 是控制面状态。
type Daemon struct {
	dataDir string
	stat    *stat.Store
	// cliID/cliSecret 是从渠道 config.json 读取的显式 OAuth 客户端凭据（可空：
	// gm.oauthclient 会按 env → 本机官方 CLI 逐级回落）。
	cliID, cliSecret string
}

// NewDaemon 创建控制面（dataDir 由 core 通过 --data 注入）。
func NewDaemon(dataDir string) *Daemon {
	d := &Daemon{dataDir: dataDir, stat: stat.OpenFor(dataDir, PluginID)}
	var cfg gm.Config
	if p := d.configPath(); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(b, &cfg)
		}
	}
	d.cliID, d.cliSecret = cfg.ClientID, cfg.ClientSecret
	return d
}

// Serve 运行插件（唯一形态 call，W3-65）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	r := registry(NewDaemon(dataDir))
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效），联调复盘看「core 发了什么 / 我们回了什么」。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	_ = plugin.ModeCall // 唯一形态（W3-65）：conversation/control 都只走 call
	return r.ServeOnce(ctx, in, out)
}

// registry 组装完整方法表（控制面 + 会话面）。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := d.loadConfig()
		if in := parseConfig(p); in.Proxy != "" || in.BaseURL != "" || in.Timeout != 0 {
			cfg = mergeOne(cfg, in)
		}
		return mustJSON(map[string]any{"config": cfg}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := mergeOne(d.loadConfig(), parseConfig(p))
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(d.authMethods()), nil
	})
	r.Handle("auth.begin", d.authBegin)
	r.Handle("auth.status", d.authStatus)
	r.Handle("auth.finish", d.authFinish)
	r.Handle("auth.cancel", d.authCancel)

	r.Handle("accounts.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.accountsList(), nil
	})
	r.Handle("accounts.resource_detail", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.resourceDetail(p)
	})
	r.Handle("accounts.refresh", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.accountRefresh(p)
	})

	r.Handle("models.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.modelsList(), nil
	})
	r.Handle("credits.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.creditsGet(p)
	})
	r.Handle("stats.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.statsGet(p), nil
	})

	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------- 配置 ----------

func (d *Daemon) configPath() string {
	if d.dataDir == "" {
		return ""
	}
	return filepath.Join(d.dataDir, "config.json")
}

func (d *Daemon) loadConfig() gm.Config {
	p := d.configPath()
	if p == "" {
		return gm.Config{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return gm.Config{}
	}
	var cfg gm.Config
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (d *Daemon) saveConfig(cfg gm.Config) error {
	p := d.configPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func mergeOne(base, in gm.Config) gm.Config {
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	return base
}

// parseConfig 解析控制面参数里的渠道配置（兼容 {"config":{...}} 与直给两种形态）。
func parseConfig(p Raw) gm.Config {
	var w struct {
		Config gm.Config `json:"config"`
	}
	if err := json.Unmarshal(p, &w); err == nil && (w.Config.Proxy != "" || w.Config.BaseURL != "" || w.Config.Timeout != 0) {
		return w.Config
	}
	var direct gm.Config
	_ = json.Unmarshal(p, &direct)
	return direct
}

// channelConfig 解析 chat.generate 参数里的 channel_config 字段。
func channelConfig(raw Raw) gm.Config {
	var w struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	_ = json.Unmarshal(raw, &w)
	return gm.ParseConfig(w.ChannelConfig)
}

// mergeConfig 用请求内嵌的渠道配置覆盖外层配置（陷阱 20：渠道配置在 channel_config）。
func mergeConfig(cfg, in gm.Config) gm.Config {
	return mergeOne(cfg, in)
}

func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     gm.DefaultTimeoutSeconds,
				"description": "上游请求超时（秒）",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"description": "高级：覆盖全部上游端点（联调/mock 用）",
			},
			"client_id": map[string]any{
				"type":        "string",
				"title":       "OAuth Client ID",
				"description": "高级：显式指定 OAuth 客户端凭据（缺省按 env → 本机官方 CLI 解析）",
			},
			"client_secret": map[string]any{
				"type":        "string",
				"title":       "OAuth Client Secret",
				"format":      "password",
				"description": "高级：显式指定 OAuth 客户端密钥",
			},
		},
	}
}

// ---------- 登录（loopback_callback 范式）----------

// authMethods 声明 loopback 登录方式（支持粘贴回调 URL 兜底）。
func (d *Daemon) authMethods() authflow.MethodsResult {
	return authflow.MethodsResult{
		Region: gm.AuthPrefix,
		Methods: []authflow.Method{{
			ID:      "oauth",
			Type:    authflow.TypeLoopback,
			Label:   "Google OAuth 登录",
			Default: true,
			Description: "打开授权页登录 Google 账号；回调到本机 127.0.0.1，" +
				"跨机场景可把回调地址粘贴回来。",
		}},
	}
}

// authBegin 发起登录：落流程 → 拉起分离的 login-worker 子进程 → 短轮询拿 AuthURL。
func (d *Daemon) authBegin(ctx context.Context, p Raw) (Raw, *Err) {
	var req authflow.BeginRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "参数解析失败: %v", err)
	}
	cfg := parseConfig(p)
	flow := gm.NewFlowStore(d.dataDir)
	flowID, err := gm.PrepareFlow(flow, cfg.Base())
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "创建登录流程失败: %v", err)
	}
	if err := d.spawnLogin(flowID); err != nil {
		_ = flow.Delete(flowID)
		return nil, errf(errkind.Conn, errkind.ScopeChannel, "启动登录进程失败: %v", err)
	}
	// 短轮询等 login-worker 绑好端口回写 AuthURL（前端 window.open 只在瞬态窗口有效）。
	authURL := ""
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if f, lerr := flow.Load(flowID); lerr == nil {
			if f.AuthURL != "" {
				authURL = f.AuthURL
				break
			}
			if f.State == gm.FlowFailed {
				msg := orDefault(f.Error, "登录进程启动后未就绪")
				_ = flow.Delete(flowID)
				return nil, errf(errkind.Conn, errkind.ScopeChannel, "发起登录失败: %s", msg)
			}
		}
		select {
		case <-ctx.Done():
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if authURL == "" {
		// worker 还在起（极少见）：流程保留，前端按 status 轮询继续等。
	}
	return mustJSON(authflow.BeginResult{
		FlowID:           flowID,
		Type:             authflow.TypeLoopback,
		Method:           orDefault(req.Method, "oauth"),
		AuthURL:          authURL,
		State:            string(authflow.StateWaitingUser),
		Prompt:           "请在浏览器中完成 Google 登录；若浏览器提示无法访问 127.0.0.1，请把地址栏里的整条回调 URL 粘贴回面板。",
		ExpiresAt:        time.Now().Add(gm.FlowTTL()).Format(time.RFC3339),
		CanPasteCallback: true,
		NextPollMS:       2000,
	}), nil
}

// spawnLogin 起一个分离的 login-worker 子进程（自身内部子命令），由其监听回调端口。
// 三个 Std* 全 nil：子进程不能碰协议 stdout（那是父进程的 IPC 通道）。
func (d *Daemon) spawnLogin(flowID string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{loginWorkerCmd, "--flow", flowID}
	if d.dataDir != "" {
		args = append(args, "--data", d.dataDir)
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Env = os.Environ()
	return cmd.Start()
}

// authStatus 总是返回 StatusResult（错误以 Error 字段承载，Go error 为 nil）。
// success 分支必须回传完整 StatusResult（含 Account）：网关据此补账落库。
func (d *Daemon) authStatus(_ context.Context, p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "参数解析失败: %v", err)
	}
	flow := gm.NewFlowStore(d.dataDir)
	f, err := flow.Load(req.FlowID)
	if err != nil {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  "登录流程不存在或已过期",
			Error: &authflow.Error{Kind: string(errkind.NotFound), Message: "登录流程不存在或已过期"},
		}), nil
	}
	res := authflow.StatusResult{State: authflow.State(f.State), Hint: f.Error}
	switch f.State {
	case gm.FlowStarting:
		res.State = authflow.StateWaitingUser
		res.Hint = orDefault(res.Hint, "正在启动本机回调监听…")
		res.NextPollMS = 500
	case gm.FlowWaitingUser:
		res.State = authflow.StateWaitingUser
		res.Hint = orDefault(res.Hint, "请在浏览器中完成登录")
		res.NextPollMS = 2000
	case gm.FlowSuccess:
		res.State = authflow.StateSuccess
		res.NextPollMS = 0
		res.Account = d.loginAccount(f)
	case gm.FlowFailed:
		res.State = authflow.StateFailed
		res.Error = &authflow.Error{Kind: string(errkind.Auth), Message: orDefault(f.Error, "登录失败")}
	case gm.FlowExpired:
		res.State = authflow.StateExpired
		res.Error = &authflow.Error{Kind: string(errkind.Auth), Message: orDefault(f.Error, "登录流程已过期，请重新发起")}
	case gm.FlowCancelled:
		res.State = authflow.StateCancelled
	default:
		res.State = authflow.StateFailed
		res.Error = &authflow.Error{Kind: string(errkind.Auth), Message: "登录流程状态未知: " + f.State}
	}
	if authflow.State(res.State).Terminal() {
		res.NextPollMS = 0
	}
	return mustJSON(res), nil
}

// loginAccount 把流程终态的账号事实拼成 authflow.Account（凭据内容绝不上报）。
func (d *Daemon) loginAccount(f *gm.Flow) *authflow.Account {
	if f == nil || f.AuthFile == "" {
		return nil
	}
	uid, nick, exp := f.UID, f.Nickname, ""
	if a, err := d.store().Load(f.AuthFile); err == nil {
		uid = orDefault(a.UID, uid)
		nick = orDefault(a.Nickname, nick)
		exp = a.ExpiresAtText()
	}
	if uid == "" {
		return nil
	}
	return &authflow.Account{
		UID:       uid,
		Nickname:  orDefault(nick, uid),
		ChannelID: PluginID,
		Region:    gm.AuthPrefix,
		ExpiresAt: exp,
		LoginKind: string(authflow.TypeLoopback),
		AuthFile:  f.AuthFile,
	}
}

// authFinish 是人工粘贴回调地址的兜底入口（CanPasteCallback=true）。
// 两条入口（callback_url / values.code）走同一条兑换路径，成功/失败后都回传完整 StatusResult。
func (d *Daemon) authFinish(ctx context.Context, p Raw) (Raw, *Err) {
	var req authflow.FinishRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "参数解析失败: %v", err)
	}
	if trimSpace(req.FlowID) == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
	}
	flow := gm.NewFlowStore(d.dataDir)
	st := d.store()
	if raw := trimSpace(req.CallbackURL); raw != "" {
		if err := gm.FinishWithCallbackURL(flow, st, req.FlowID, raw); err != nil {
			return nil, errf(loginErrKind(err), scopeOfKind(loginErrKind(err)), "完成登录失败: %v", err)
		}
		return d.authStatus(ctx, p)
	}
	if code := trimSpace(req.Values["code"]); code != "" {
		if err := gm.FinishWithCode(flow, st, req.FlowID, code); err != nil {
			return nil, errf(loginErrKind(err), scopeOfKind(loginErrKind(err)), "完成登录失败: %v", err)
		}
		return d.authStatus(ctx, p)
	}
	return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请提供回调地址（callback_url）或授权码（values.code）")
}

// loginErrKind 把登录阶段的错误归到登录域（输入问题归 Auth，不当渠道故障冷却）。
func loginErrKind(err error) errkind.Kind {
	if err == nil {
		return errkind.Auth
	}
	if err == os.ErrNotExist {
		return errkind.NotFound
	}
	return errkind.Auth
}

// authCancel 取消登录：先写终态再删流程文件（顺序不能反：worker 见文件消失即退出）。
func (d *Daemon) authCancel(_ context.Context, p Raw) (Raw, *Err) {
	var req authflow.CancelRequest
	_ = json.Unmarshal(p, &req)
	if trimSpace(req.FlowID) == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
	}
	flow := gm.NewFlowStore(d.dataDir)
	if _, err := flow.Load(req.FlowID); err != nil {
		// 已经不存在（已成功/已过期/已取消）视为幂等成功。
		return mustJSON(map[string]any{"ok": true}), nil
	}
	_ = flow.Update(req.FlowID, func(f *gm.Flow) { f.State = gm.FlowCancelled })
	_ = flow.Delete(req.FlowID)
	return mustJSON(map[string]any{"ok": true}), nil
}

// ---------- 账号 ----------

// store 返回凭据仓库（懒构造）。
func (d *Daemon) store() *gm.Store { return gm.NewStore(d.dataDir) }

// accountsList 列出凭据目录里的全部账号。
func (d *Daemon) accountsList() Raw {
	list, err := d.store().List()
	out := []meta.AccountInfo{}
	if err == nil {
		for _, a := range list {
			out = append(out, meta.AccountInfo{
				UID:       a.UID,
				Nickname:  a.Nickname,
				Status:    accountStatus(a),
				LoginKind: string(authflow.TypeLoopback),
				ExpiresAt: a.ExpiresAtText(),
				ChannelID: PluginID,
				Region:    gm.AuthPrefix,
				Prefixes:  []string{gm.AuthPrefix},
				AuthFile:  gm.AuthFileName(a),
			})
		}
	}
	return mustJSON(map[string]any{"accounts": out})
}

// accountStatus 由到期时间推展示状态（不额外打上游）。
func accountStatus(a *gm.Auth) string {
	if a.Expired() {
		return "expired"
	}
	return "ok"
}

// findAccount 按标识找账号：uid / 展示名 / auth 文件名皆可。
func (d *Daemon) findAccount(uid string) (*gm.Auth, error) {
	st := d.store()
	if trimSpace(uid) == "" {
		// 单账号渠道常用：不给 uid 就取第一个。
		list, err := st.List()
		if err != nil || len(list) == 0 {
			return nil, os.ErrNotExist
		}
		return list[0], nil
	}
	return st.FindByUID(uid)
}

// resourceDetail 是额度明细（裸数组契约，W3-17）。
func (d *Daemon) resourceDetail(p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, err := d.findAccount(accountUIDOf(p))
	if err != nil {
		return mustJSON([]meta.ResourceItem{}), nil
	}
	_, items, derr := d.client(cfg).UserResourceDetail(a)
	if derr != nil || len(items) == 0 {
		return mustJSON([]meta.ResourceItem{}), nil
	}
	return mustJSON(items), nil
}

// accountRefresh 刷新账号：调一次配额查询验证登录态（顺带刷新缓存）。
func (d *Daemon) accountRefresh(p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, err := d.findAccount(accountUIDOf(p))
	if err != nil {
		return nil, errf(errkind.NotFound, errkind.ScopeAccount, "未找到账号 %s", accountUIDOf(p))
	}
	if _, derr := d.client(cfg).UserResource(a); derr != nil {
		return nil, errf(errkind.SessionDead, errkind.ScopeAccount, "账号校验失败: %v", derr)
	}
	return mustJSON(map[string]any{"ok": true, "message": "账号有效（配额查询成功）"}), nil
}

// accountUIDOf 从控制面参数里取账号标识。
func accountUIDOf(p Raw) string {
	var w struct {
		UID  string `json:"uid"`
		Auth string `json:"auth"`
	}
	_ = json.Unmarshal(p, &w)
	return orDefault(w.UID, w.Auth)
}

// ---------- 模型 / 额度 / 统计 ----------

// modelsList 静态表（用户拍板不拉远端目录，见 gm/models.go）。
func (d *Daemon) modelsList() Raw {
	return mustJSON(map[string]any{"models": prefixModels(gm.StaticModels())})
}

func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = gm.PrefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

// creditsGet 返回配额摘要（balance = 剩余百分比 0~100，上游没有绝对额度）。
func (d *Daemon) creditsGet(p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, err := d.findAccount(accountUIDOf(p))
	if err != nil {
		return mustJSON(map[string]any{
			"balance": nil, "items": []meta.ResourceItem{}, "unit": "percent",
			"note": "未找到账号",
		}), nil
	}
	balance, items, derr := d.client(cfg).UserResourceDetail(a)
	if derr != nil {
		return mustJSON(map[string]any{
			"balance": nil, "items": []meta.ResourceItem{}, "unit": "percent",
			"note": "配额查询失败: " + derr.Error(),
		}), nil
	}
	return mustJSON(map[string]any{"balance": balance, "items": items, "unit": "percent"}), nil
}

func (d *Daemon) statsGet(p Raw) Raw {
	var q struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &q)
	days := q.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summary{Days: []stat.Day{}})
	}
	return mustJSON(stat.Summarize(d.stat.Query(days)))
}

// client 构造按配置定制的上游客户端。
func (d *Daemon) client(cfg gm.Config) *gm.Client {
	c := gm.NewWithBase(cfg.Base())
	return c.Configure(cfg.Proxy, cfg.Timeout, cfg.BaseURL, orDefault(cfg.ClientID, d.cliID), orDefault(cfg.ClientSecret, d.cliSecret))
}

// trimSpace 去首尾空白（本地简化，避免各处直接引 strings）。
func trimSpace(s string) string { return strings.TrimSpace(s) }

// loginWorkerCmd 是内部子命令名（不入帮助、不面向人类）：
// auth.begin 拉起的后台进程，由它监听回调端口并跑完整 loopback 流程。
const loginWorkerCmd = "login-worker"
