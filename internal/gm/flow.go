// flow.go 登录流程的落盘与跨进程编排（WW3 插件形态，W3-20「一请求一进程」）。
//
// 与旧版 app 内常驻 Start/Poll 的差异：
//   - loopback 监听只活在 `auth.begin` 拉起的 login 子进程里（RunLoopback），
//     进程退出监听即消失 —— 因此面板侧必须提供 `auth.finish` 粘贴回调兜底
//     （FinishWithCallbackURL，CanPasteCallback=true）；
//   - 流程状态落盘 `<data>/auths/flows/<flow_id>.json`，让新起的进程
//     （auth.status 每 next_poll_ms 一次）能看到同一份状态；
//   - 兑换与身份解析**零分叉**复用 login.go 的 exchange / identityOf / SaveAuth。
//
// 已知限制（写进最终报告）：自动收回调在插件形态下不可保证 —— 面板与本插件
// 之间没有常驻 IPC，浏览器回调打到的端口随 login 子进程生死；若子进程已被
// 回收（或跨机部署），用户走「粘贴回调 URL」兜底。
package gm

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 流程状态（与 protocol/authflow.State 字面量一致，但不引 protocol 包，保持 gm 纯净）。
const (
	FlowStarting    = "starting"
	FlowWaitingUser = "waiting_user"
	FlowSuccess     = "success"
	FlowFailed      = "failed"
	FlowExpired     = "expired"
	FlowCancelled   = "cancelled"
)

// flowTerminal 报告流程是否处于终态。
func flowTerminal(s string) bool {
	switch s {
	case FlowSuccess, FlowFailed, FlowExpired, FlowCancelled:
		return true
	}
	return false
}

// FlowTTL 暴露本次登录流程的最长存活时间，供 auth.begin 对齐等待/过期提示。
func FlowTTL() time.Duration { return flowTTL }

// Flow 一次登录流程的持久化状态。
type Flow struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Port / RedirectURI / AuthURL 在 RunLoopback 起监听后回填。
	Port        int    `json:"port,omitempty"`
	RedirectURI string `json:"redirectUri,omitempty"`
	AuthURL     string `json:"authUrl,omitempty"`
	// StateVal 是 OAuth `state` 参数（randomState()，32 hex）。
	// ⚠️ 粘贴兜底（auth.finish）在**另一个进程**里校验它，必须落盘。
	StateVal  string `json:"stateVal,omitempty"`
	Base      string `json:"base,omitempty"`
	CreatedAt int64  `json:"createdAt"`
	Error     string `json:"error,omitempty"`

	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	// AuthFile 是凭据文件基名（不含 .json）。
	AuthFile string `json:"authFile,omitempty"`
}

// FlowStore 管理 <data>/auths/flows/<flow_id>.json。
type FlowStore struct {
	Dir string
	mu  sync.Mutex
}

// NewFlowStore 构造流程存储（dir 是数据目录）。
func NewFlowStore(dir string) *FlowStore { return &FlowStore{Dir: dir} }

func (s *FlowStore) flowsDir() string { return filepath.Join(s.Dir, "auths", "flows") }

// flowFileName 防路径穿越：只取基名，空/./.. 视为非法。
func flowFileName(id string) string {
	base := filepath.Base(strings.TrimSpace(id))
	if base == "" || base == "." || base == ".." {
		return "invalid"
	}
	return base
}

func (s *FlowStore) path(id string) string {
	return filepath.Join(s.flowsDir(), flowFileName(id)+".json")
}

// Save 原子写流程（目录 0700、文件 0600）。
func (s *FlowStore) Save(f *Flow) error {
	if f == nil || strings.TrimSpace(f.ID) == "" {
		return errors.New("gemini: flow 缺少 id")
	}
	if err := os.MkdirAll(s.flowsDir(), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	path := s.path(f.ID)
	tmp, err := os.CreateTemp(s.flowsDir(), ".flow-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Load 读取流程。
func (s *FlowStore) Load(id string) (*Flow, error) {
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		return nil, err
	}
	var f Flow
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	if f.ID == "" {
		f.ID = flowFileName(id)
	}
	return &f, nil
}

// Update 读改写一条流程。
func (s *FlowStore) Update(id string, fn func(*Flow)) error {
	f, err := s.Load(id)
	if err != nil {
		return err
	}
	fn(f)
	return s.Save(f)
}

// Delete 删除流程（不存在视为成功）。
func (s *FlowStore) Delete(id string) error {
	err := os.Remove(s.path(id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// PrepareFlow 新建一条登录流程并落盘，返回 flow_id。
func PrepareFlow(fs *FlowStore, base string) (string, error) {
	id, err := uuid4()
	if err != nil {
		return "", err
	}
	f := &Flow{
		ID:        id,
		State:     FlowStarting,
		Base:      strings.TrimSpace(base),
		CreatedAt: time.Now().Unix(),
	}
	if err := fs.Save(f); err != nil {
		return "", err
	}
	return id, nil
}

// RunLoopback 在 login 子进程里跑完整 loopback 流程：
// 先监听 → 拼 URL → 回填流程 → 等回调/粘贴/超时 → 兑换 → 落凭据 → 流程置终态。
//
// onReady 在 AuthURL 就绪时被调一次（调用方拿去打印/上报）。
// 返回 nil 表示流程已按终态落盘（成功/失败/过期/取消都算正常返回）。
func RunLoopback(ctx context.Context, fs *FlowStore, as *Store, flowID string, onReady func(Flow)) error {
	fail := func(format string, a ...any) error {
		msg := fmt.Sprintf(format, a...)
		_ = fs.Update(flowID, func(f *Flow) {
			f.State = FlowFailed
			f.Error = msg
		})
		return errors.New(msg)
	}
	f, err := fs.Load(flowID)
	if err != nil {
		return fail("登录流程不存在或已过期：%v", err)
	}

	// OAuth 客户端凭据（env → 本机官方 CLI）：缺了直接终态，文案可操作。
	if ClientID() == "" || ClientSecret() == "" {
		logOAuthDiagnosis("缺失")
		return fail("%v", ErrOAuthClientMissing)
	}
	logOAuthDiagnosis("就绪")

	// ⚠️ 顺序硬约束：**先监听、再拼 URL**（先拼会在换端口时 redirect_uri_mismatch）。
	lns, port, err := listenCallback(0)
	if err != nil {
		return fail("%v", err)
	}
	defer closeAll(lns)

	stateVal := randomState()
	redirectURI := fmt.Sprintf("http://%s:%d%s", RedirectHost, port, CallbackPath)
	authURL := buildAuthURL(stateVal, redirectURI)
	f.Port = port
	f.RedirectURI = redirectURI
	f.StateVal = stateVal
	f.AuthURL = authURL
	f.State = FlowWaitingUser
	if err := fs.Save(f); err != nil {
		return fail("登录流程落盘失败：%v", err)
	}
	if onReady != nil {
		onReady(*f)
	}

	sess := &loginSession{state: state{
		State:        stateVal,
		RedirectURI:  redirectURI,
		CallbackPort: port,
		AuthURL:      authURL,
		CreatedAt:    time.Now().Unix(),
	}}
	mux := http.NewServeMux()
	mux.HandleFunc(CallbackPath, sess.handleCallback)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	for _, ln := range lns {
		l := ln
		go func() { _ = srv.Serve(l) }()
	}
	defer func() { _ = srv.Close() }()
	replaceSession(sess)
	defer Shutdown()

	client := NewClient()
	deadline := time.NewTimer(flowTTL)
	defer deadline.Stop()
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = fs.Update(flowID, func(f *Flow) {
				if !flowTerminal(f.State) {
					f.State = FlowCancelled
				}
			})
			return nil
		case <-deadline.C:
			_ = fs.Update(flowID, func(f *Flow) {
				f.State = FlowExpired
				f.Error = "登录超时（6 分钟未收到授权回调），请重新发起"
			})
			return nil
		case <-tick.C:
			// 流程文件被删（auth.cancel）或已被其它进程置为终态（auth.finish 兑换成功）→ 退出。
			cur, err := fs.Load(flowID)
			if err != nil {
				return nil // 文件没了 = 取消
			}
			if flowTerminal(cur.State) {
				return nil
			}
			code, errMsg, ok := sess.snapshot()
			if !ok {
				continue
			}
			if errMsg != "" {
				return fail("登录失败: %s", errMsg)
			}
			res, terminal, err := exchange(client, sess.state, code)
			if err != nil {
				if terminal {
					// 拿到过 HTTP 响应：授权码很可能已被消费，重试没意义。
					return fail("登录失败: %v", err)
				}
				// 传输层抖动：pending 保留，下个 tick 重试（同一 code 重兑）。
				continue
			}
			name, err := saveLoginResult(as, res)
			if err != nil {
				return fail("%v", err)
			}
			_ = fs.Update(flowID, func(f *Flow) {
				f.State = FlowSuccess
				f.UID = res.UID
				f.Nickname = res.Nickname
				f.AuthFile = name
			})
			return nil
		}
	}
}

// FinishWithCode / FinishWithCallbackURL 是 **daemon 进程**侧的粘贴兜底：
// 浏览器回调打不进来时（跨机面板 / login 子进程已退出），用户把跳转后的整条
// 回调 URL 粘给 auth.finish，daemon 直接兑换。状态校验用流程文件里的 StateVal。

// FinishWithCode 用裸授权码兑换（协议测试/高级用法）。
func FinishWithCode(fs *FlowStore, as *Store, flowID, code string) error {
	f, err := fs.Load(flowID)
	if err != nil {
		return fmt.Errorf("登录流程不存在或已过期: %w", err)
	}
	if strings.TrimSpace(f.RedirectURI) == "" {
		return errors.New("登录流程尚未就绪（没有 redirect_uri），请重新发起")
	}
	return finishExchange(fs, as, f, code)
}

// FinishWithCallbackURL 解析粘贴的回调 URL（含 state=…&code=…）并兑换。
//
// 校验链与 handleCallback 同一条：state 逐字比对（**强制**）→ error 透传 → code 必需。
func FinishWithCallbackURL(fs *FlowStore, as *Store, flowID, raw string) error {
	f, err := fs.Load(flowID)
	if err != nil {
		return fmt.Errorf("登录流程不存在或已过期: %w", err)
	}
	raw = strings.TrimSpace(raw)
	// 容错三种形态：纯 query（"?code=…"）、完整 URL、裸 code。
	q, qerr := url.ParseQuery(strings.TrimPrefix(raw, "?"))
	if qerr != nil || (q.Get("code") == "" && q.Get("state") == "" && q.Get("error") == "") {
		if u, uerr := url.Parse(raw); uerr == nil && u.Query() != nil {
			q = u.Query()
		}
	}
	if f.StateVal == "" {
		return errors.New("登录流程尚未就绪（没有 state），请重新发起")
	}
	// state 强制校验（与本机回调同一条规则；粘贴的可能是上一次登录的遗留地址）。
	got := q.Get("state")
	if got == "" {
		return errors.New("回调缺少 state 参数，已拒绝")
	}
	if got != f.StateVal {
		return errors.New("state 不匹配，已拒绝该回调（多半是上一次登录遗留的地址，请用本次登录后跳转的那条）")
	}
	if e := q.Get("error"); e != "" {
		desc := firstNonEmpty(q.Get("error_description"), e)
		_ = fs.Update(flowID, func(f *Flow) { f.State = FlowFailed; f.Error = "登录失败: " + desc })
		return fmt.Errorf("登录失败: %s", desc)
	}
	code := q.Get("code")
	if code == "" {
		return errors.New("回调缺少 code 参数：请复制含 code=… 的整条 URL")
	}
	return finishExchange(fs, as, f, code)
}

// finishExchange 兑换 + 落凭据 + 流程置成功（FinishWith* 共用尾巴）。
func finishExchange(fs *FlowStore, as *Store, f *Flow, code string) error {
	st := state{
		State:        f.StateVal,
		RedirectURI:  f.RedirectURI,
		CallbackPort: f.Port,
		CreatedAt:    f.CreatedAt,
	}
	res, terminal, err := exchange(NewClient(), st, code)
	if err != nil {
		msg := err.Error()
		_ = fs.Update(f.ID, func(f *Flow) {
			// 非终态（传输抖动）不置败：用户重试粘贴即可；终态才落败。
			if terminal {
				f.State = FlowFailed
				f.Error = "登录失败: " + msg
			}
		})
		return err
	}
	name, err := saveLoginResult(as, res)
	if err != nil {
		_ = fs.Update(f.ID, func(f *Flow) { f.State = FlowFailed; f.Error = err.Error() })
		return err
	}
	return fs.Update(f.ID, func(f *Flow) {
		f.State = FlowSuccess
		f.UID = res.UID
		f.Nickname = res.Nickname
		f.AuthFile = name
	})
}

// saveLoginResult 落凭据并返回文件基名（不含 .json）。
func saveLoginResult(as *Store, r Result) (string, error) {
	path, err := SaveAuth(filepath.Join(as.Dir, "auths"), r)
	if err != nil {
		return "", err
	}
	base := strings.TrimSuffix(filepath.Base(path), ".json")
	// 回填 FilePath 为 Store 口径（Load/写回走同一实现）。
	return base, nil
}

// uuid4 生成随机流程 id（v4 形态）。
func uuid4() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
