// gemini-ext：Gemini Code Assist 渠道插件。
//
// 渠道特性：OAuth loopback 登录（Google），v1internal 信封 + 逐字身份五头，
// 唯一模型 gemini-3.8-flash，思考档位走 reasoning_effort 下拉框。
//
// 命令行形态（契约见 protocol/docs/PLUGIN_CLI.md）：
//
//	gemini-ext.exe <command> --data <dir> [--switch value ...]
//
//	call          协议本体：stdin 读一帧 invoke → 事件 + result → 退出（core 的调用方式）
//	manifest      输出 manifest.json
//	ping          控制面逐项自检
//	login         发起登录（打印授权 URL；等价于 auth.begin，便利命令）
//	status        查登录流程状态（--flow <id>）
//	accounts      列出账号
//	models        拉模型列表（带 gemini/ 前缀）
//	chat          直接对话，正文打到 stdout
//
// 另有内部子命令 login-worker（不入帮助）：auth.begin 拉起的后台进程，
// 监听 127.0.0.1 回调端口并跑完整 loopback 流程，失败信息只写日志文件。
//
// 数据目录（W3-21/22）：<data>/{auths,logs,stat}；凭据在 <data>/auths/gemini-<uid>.json。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"wild-work3/gemini-ext/internal/channel"
	"wild-work3/gemini-ext/internal/gm"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/plugin"
)

// loginWorkerCmd 是内部子命令名（不入帮助、不面向人类）：auth.begin 拉起的后台进程。
const loginWorkerCmd = "login-worker"

// dataDirGlobal 是本次进程解析出的数据目录（便利命令要显式传给子进程）。
var dataDirGlobal string

func main() {
	// 内部子命令最前：login-worker 不入帮助（与 lobsterai-ext 同形）。
	if len(os.Args) > 1 && os.Args[1] == loginWorkerCmd {
		os.Exit(runLoginWorker(os.Args[2:]))
	}

	app := cli.NewApp("gemini-ext", "Gemini Code Assist 渠道插件（OAuth loopback 登录）", "call")
	channelManifest := channel.Manifest()
	app.SetManifestVersion(channelManifest.ID, channelManifest.Version,
		channelManifest.Protocol.Min, channelManifest.Protocol.Max) // --version 自报身份（W3-57）

	// ---- 协议本体 ----
	cCall := app.Cmd("call", "协议本体：一次性执行一条 invoke（core 的调用方式）")
	pCall := cCall.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）")
	cManifest := app.Cmd("manifest", "输出 manifest.json")
	pManOut := cManifest.Str("out", "", "写到文件（缺省打到 stdout）")

	// ---- 便利命令 ----
	cPing := app.Cmd("ping", "控制面逐项自检")
	nPing := addNetFlags(cPing)
	cLogin := app.Cmd("login", "发起登录（打印授权 URL，等价 auth.begin）")
	nLogin := addNetFlags(cLogin)
	cStatus := app.Cmd("status", "查询登录流程状态")
	nStatus := addNetFlags(cStatus)
	statusFlow := cStatus.Str("flow", "", "登录流程 ID（login 输出的 flow_id）")
	cAccounts := app.Cmd("accounts", "列出账号")
	nAccounts := addNetFlags(cAccounts)
	cModels := app.Cmd("models", "拉模型列表（带 gemini/ 前缀）")
	nModels := addNetFlags(cModels)
	cChat := app.Cmd("chat", "发起一次对话，正文打到 stdout")
	nChat := addNetFlags(cChat)
	chatModel := cChat.Str("model", os.Getenv("WW3_MODEL"), "模型名，如 gemini/gemini-3.8-flash")
	chatPrompt := cChat.Str("prompt", "你好，请用一句话自我介绍", "提示词")
	chatRaw := cChat.Str("raw", "", "直接给出 chat.generate 的 JSON 请求体（调试用，覆盖 --prompt）")

	cmd, err := app.Parse(os.Args[1:])
	if err != nil {
		if err == cli.ErrHelp {
			return
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	var dataFlag string
	switch cmd.CmdName() {
	case "call":
		dataFlag = *pCall
	case "ping":
		dataFlag = *nPing.data
	case "login":
		dataFlag = *nLogin.data
	case "status":
		dataFlag = *nStatus.data
	case "accounts":
		dataFlag = *nAccounts.data
	case "models":
		dataFlag = *nModels.data
	case "chat":
		dataFlag = *nChat.data
	}
	dataDirGlobal = cli.ResolveData(dataFlag)
	// manifest 是纯元数据命令（core/gateway 安装对表会跑它），不该为它建数据目录：
	// core 调 `exe manifest` 时不带 --data，若这里无条件 NewLogger，日志会落到 exe 所在
	// 目录（plugins/<id>/logs/），污染安装树（W3-58）。
	if cmd.CmdName() != "manifest" {
		channel.Log, _ = cli.NewLogger("gemini", cli.LogPath(dataDirGlobal, "gemini"))
		if channel.Log != nil {
			defer channel.Log.Close()
		}
	}

	switch cmd.CmdName() {
	case plugin.ModeCall:
		if err := channel.Serve(context.Background(), dataDirGlobal, os.Stdin, os.Stdout); err != nil {
			fail("%s 退出: %v", cmd.CmdName(), err)
		}
	case "manifest":
		b, _ := json.MarshalIndent(channel.Manifest(), "", "  ")
		if *pManOut != "" {
			if err := os.WriteFile(*pManOut, append(b, '\n'), 0o644); err != nil {
				fail("写 %s 失败: %v", *pManOut, err)
			}
			fmt.Fprintf(os.Stderr, "已写出 %s\n", *pManOut)
			return
		}
		fmt.Println(string(b))
	case "login":
		runLogin(nLogin.cfg())
	case "status":
		runStatus(nStatus.cfg(), *statusFlow)
	case "accounts":
		runAccounts(nAccounts.cfg())
	case "models":
		runModels(nModels.cfg())
	case "chat":
		runChat(nChat.cfg(), *nChat.auth, *chatModel, *chatPrompt, *chatRaw)
	case "ping":
		runPing(nPing.cfg())
	default:
		fail("未知命令: %s", cmd.CmdName())
	}
}

// runLoginWorker 是后台登录进程主体：监听回调端口、守候授权码、换取凭据落盘。
// 失败信息写日志文件，绝不碰 stdout（本进程从不输出协议）。
func runLoginWorker(args []string) int {
	fs := flag.NewFlagSet(loginWorkerCmd, flag.ContinueOnError)
	data := fs.String("data", "", "插件数据目录")
	flow := fs.String("flow", "", "登录流程 ID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *flow == "" {
		return 2
	}
	dataDir := cli.ResolveData(*data)
	log, _ := cli.NewLogger("gemini", cli.LogPath(dataDir, "login-worker"))
	if log != nil {
		defer log.Close()
	}
	logf := func(f gm.Flow) {
		if log != nil {
			log.Infof("回调已就绪 flow=%s port=%d redirect=%s", f.ID, f.Port, f.RedirectURI)
		}
	}
	fsStore := gm.NewFlowStore(dataDir)
	st := gm.NewStore(dataDir)
	if err := gm.RunLoopback(context.Background(), fsStore, st, *flow, logf); err != nil {
		if log != nil {
			log.Errorf("login-worker 退出: %v", err)
		}
		return 1
	}
	return 0
}

// netFlags 是 §3 契约网络开关。
type netFlags struct {
	data    *string
	config  *string
	auth    *string
	proxy   *string
	baseURL *string
	timeout *int
}

func addNetFlags(c *cli.Command) *netFlags {
	n := &netFlags{
		data:    c.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）"),
		config:  c.Str("config", "", "渠道配置 JSON，或 @文件路径"),
		auth:    c.Str("auth", os.Getenv("WW3_AUTH"), "账号标识（缺省取第一个账号）"),
		proxy:   c.Str("proxy", os.Getenv("WW3_PROXY"), "出站代理"),
		baseURL: c.Str("base-url", os.Getenv("WW3_BASE_URL"), "上游基址覆盖（联调/mock）"),
	}
	n.timeout = c.Int("timeout", gm.DefaultTimeoutSeconds, "上游超时（秒）")
	return n
}

// cfg 组装渠道配置：--config 为底，其余显式开关覆盖。
func (n *netFlags) cfg() map[string]any {
	cfg := map[string]any{}
	if s := *n.config; s != "" {
		if err := json.Unmarshal([]byte(cli.ConfigArg(s)), &cfg); err != nil {
			fail("--config 解析失败: %v", err)
		}
	}
	if v := *n.baseURL; v != "" {
		cfg["base_url"] = v
	}
	if v := *n.proxy; v != "" {
		cfg["proxy"] = v
	}
	if *n.timeout > 0 {
		cfg["timeout"] = *n.timeout
	}
	return cfg
}

// callOnce 起一个一次性子进程调一个方法（与 core 的调用方式完全一致，无 CLI 捷径）。
func callOnce(method string, params any) string {
	exe, err := os.Executable()
	if err != nil {
		fail("定位自身可执行文件失败: %v", err)
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("gemini-call", exe, args, channel.Log)
	if err != nil {
		fail("启动子进程失败: %v", err)
	}
	defer p.Close()
	res, err := p.InvokeSimple(context.Background(), method, params)
	if err != nil {
		fail("%s 失败: %v", method, err)
	}
	return string(res.Raw)
}

func runLogin(cfg map[string]any) {
	fmt.Println(cli.RedactJSON(callOnce("auth.begin", map[string]any{"config": cfg})))
}

func runStatus(cfg map[string]any, flowID string) {
	if flowID == "" {
		fail("请提供 --flow <flow_id>")
	}
	fmt.Println(cli.RedactJSON(callOnce("auth.status", map[string]any{"config": cfg, "flow_id": flowID})))
}

func runAccounts(cfg map[string]any) {
	fmt.Println(cli.RedactJSON(callOnce("accounts.list", map[string]any{"config": cfg})))
}

func runModels(cfg map[string]any) {
	fmt.Println(cli.RedactJSON(callOnce("models.list", map[string]any{"config": cfg})))
}

// runPing 控制面逐项自检（纯离线：不探会打真实上游的方法）。
func runPing(cfg map[string]any) {
	probes := []string{"config.schema", "auth.methods", "models.list", "accounts.list",
		"credits.get", "stats.get"}
	for _, m := range probes {
		r, err := spawnInvoke(m, map[string]any{"config": cfg})
		if err != nil {
			fmt.Fprintf(os.Stderr, "✗ %s: %v\n", m, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "✓ %s → %s\n", m, truncateStr(r, 260))
	}
}

// spawnInvoke 起一次性子进程调一个方法并返回裸 result。
func spawnInvoke(method string, params any) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("gemini-call", exe, args, channel.Log)
	if err != nil {
		return "", err
	}
	defer p.Close()
	r, err := p.InvokeSimple(context.Background(), method, params)
	if err != nil {
		return "", err
	}
	return string(r.Raw), nil
}

// runChat 命令行直接对话：spawn 自身 call 子进程走真实 IPC，正文打到 stdout。
func runChat(cfg map[string]any, authName, model, prompt, rawBody string) {
	if model == "" {
		model = gm.PrefixModel("gemini-3.8-flash")
	}
	req := chat.GenerateRequest{Model: model, Stream: true, AccountUID: authName,
		ConversationID: fmt.Sprintf("cli-%d", os.Getpid())}
	if rawBody != "" {
		if err := json.Unmarshal([]byte(rawBody), &req); err != nil {
			fail("--raw 解析失败: %v", err)
		}
	} else {
		req.Messages = []chat.ChatMessage{{Role: "user", Content: prompt}}
	}
	req.ChannelConfig, _ = json.Marshal(cfg)

	exe, err := os.Executable()
	if err != nil {
		fail("定位自身可执行文件失败: %v", err)
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("gemini-call", exe, args, channel.Log)
	if err != nil {
		fail("启动子进程失败: %v", err)
	}
	defer p.Close()
	p.Out = os.Stdout // 正文实时输出到 stdout
	res, err := p.Invoke(context.Background(), cli.Step{Method: "chat.generate", Params: req, Stream: true})
	if err != nil {
		fail("chat.generate 失败: %v", err)
	}
	fmt.Fprintf(os.Stderr, "\n[结果] ok=%v finish=%s tokens=%d/%d 耗时=%dms 首字=%dms\n",
		res.OK, res.Finish, res.UsageInt("prompt_tokens"), res.UsageInt("completion_tokens"),
		res.UsageInt("time_ms"), res.UsageInt("first_token_ms"))
	if !res.OK {
		os.Exit(2)
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
