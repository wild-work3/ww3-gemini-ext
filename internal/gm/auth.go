package gm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// ChannelName 是凭据文件名的渠道前缀（`auths/gemini-<uid>.json`），
// 同时也是 core 侧 account_uid 的命名空间；唯一声明在 config.go。
// Auth 是渠道凭据（token 只落插件私有目录，永不过 IPC）。
//
// 字段口径照主仓 auth.Auth 的落盘形（camelCase json tag），这样主仓工具链与
// 本插件读写同一份 `auths/*.json` 不会漂移。
type Auth struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken,omitempty"`
	// ExpiresAt 是 access token 到期时刻（**Unix 秒**）。
	// Google 的 access token 是 opaque token（`ya29.` 开头），不是 JWT，没有 exp 可读。
	ExpiresAt int64  `json:"expiresAt,omitempty"`
	Domain    string `json:"domain,omitempty"`
	APIHost   string `json:"apiHost,omitempty"`
	UID       string `json:"uid,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	// Extra 是渠道专有字段（cloudaicompanionProject / paid_tier*），键名见 constants.go。
	Extra map[string]string `json:"extra,omitempty"`
	// AuthFile 是文件名基名（不含 .json），也是 core 的 account_uid。
	AuthFile string `json:"-"`
	// FilePath 是落盘绝对路径（空 = 只存在于内存，写回时跳过）。
	FilePath string `json:"-"`

	// mu 保护并发读写：worker 续期回写与 request 侧读 token/Extra 可能并行。
	// 通过下方 RLock/Lock 系列方法使用（命名成员而非嵌入，避免 json 处理歧义）。
	mu sync.RWMutex
}

// RLock / RUnlock / Lock / Unlock 委托给内部读写锁（客户端代码按老 auth.Auth 口径调用）。
func (a *Auth) RLock()   { a.mu.RLock() }
func (a *Auth) RUnlock() { a.mu.RUnlock() }
func (a *Auth) Lock()    { a.mu.Lock() }
func (a *Auth) Unlock()  { a.mu.Unlock() }

// AccessTokenValue 取 access token 快照（锁内读）。
func (a *Auth) AccessTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.AccessToken
}

// SaveAtomic 把凭据原子写回它自己的 FilePath（空 = 内存凭据，静默跳过）。
func (a *Auth) SaveAtomic() error {
	if a == nil || strings.TrimSpace(a.FilePath) == "" {
		return nil
	}
	return writeAuthPath(a, a.FilePath)
}

// AuthError 携带错误种类的凭据/上游错误。
type AuthError struct {
	Kind   errkind.Kind
	Msg    string
	Status int
}

func (e *AuthError) Error() string { return e.Msg }

// AuthName 返回凭据文件基名（去 .json），也是 core 的 account_uid。
func AuthName(uid string) string { return ChannelName + "-" + uid }

// AuthFileName 返回账号对应的凭据文件名（不带 .json）：有落盘路径用路径基名，否则按 uid 推。
func AuthFileName(a *Auth) string {
	if a == nil {
		return ""
	}
	if a.AuthFile != "" {
		return a.AuthFile
	}
	if a.FilePath != "" {
		return strings.TrimSuffix(filepath.Base(a.FilePath), ".json")
	}
	return AuthName(a.UID)
}

// ExpiresAtText 返回 RFC3339 文本（空表示未知）。
func (a *Auth) ExpiresAtText() string {
	if a == nil || a.ExpiresAt <= 0 {
		return ""
	}
	return time.Unix(a.ExpiresAt, 0).Format(time.RFC3339)
}

// Expired 判断凭据是否已过期（预留 60s 余量，避免边界上撞 401）。
func (a *Auth) Expired() bool {
	if a == nil || a.ExpiresAt <= 0 {
		return false
	}
	return time.Now().Unix() >= a.ExpiresAt-60
}

// authFile 是固定嵌套落盘形：{"auth":{...},"account":{...}}。
type authFile struct {
	Auth    json.RawMessage `json:"auth"`
	Account authAccount     `json:"account"`
}

type authAccount struct {
	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	Domain   string `json:"domain,omitempty"`
	APIHost  string `json:"apiHost,omitempty"`
}

// Store 管理 <data>/auths/gemini-<uid>.json 凭据。
type Store struct {
	Dir string
}

// NewStore 构造凭据存储（dir 是数据目录，不是 auths 目录）。
func NewStore(dir string) *Store { return &Store{Dir: dir} }

// authDir 返回凭据目录。
func (s *Store) authDir() string { return filepath.Join(s.Dir, "auths") }

// Path 返回凭据文件路径。
func (s *Store) Path(name string) string {
	return filepath.Join(s.authDir(), strings.TrimSuffix(name, ".json")+".json")
}

// Load 按 account_uid（文件基名）读取凭据。
func (s *Store) Load(name string) (*Auth, error) {
	name = strings.TrimSuffix(filepath.Base(strings.TrimSpace(name)), ".json")
	if name == "" {
		return nil, errors.New("gemini: 凭据名不能为空")
	}
	path := s.Path(name)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a, err := parseAuthFile(data)
	if err != nil {
		return nil, err
	}
	a.AuthFile = name
	a.FilePath = path
	return a, nil
}

// Save 原子写入凭据（目录 0700、文件 0600，固定嵌套形）。
func (s *Store) Save(a *Auth) (string, error) {
	if a == nil {
		return "", errors.New("凭据为空")
	}
	name := strings.TrimSpace(a.AuthFile)
	if name == "" {
		uid := sanitizeFileID(a.UID)
		if uid == "" {
			return "", errors.New("凭据缺少 uid，无法确定文件名")
		}
		name = AuthName(uid)
	}
	a.AuthFile = name
	if err := os.MkdirAll(s.authDir(), 0o700); err != nil {
		return "", err
	}
	path := s.Path(name)
	if err := writeAuthPath(a, path); err != nil {
		return "", err
	}
	a.FilePath = path
	return name, nil
}

// WriteAuthFile 把凭据写回它自己的 FilePath（project / 档位探测后的回写用）。
//
// FilePath 为空时静默跳过：内存凭据（比如临时导入的）不该凭空造出一个文件。
func WriteAuthFile(a *Auth) error {
	if a == nil || strings.TrimSpace(a.FilePath) == "" {
		return nil
	}
	return writeAuthPath(a, a.FilePath)
}

// writeAuthPath 原子写一份凭据到指定路径。
func writeAuthPath(a *Auth, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	authRaw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	payload, err := json.MarshalIndent(authFile{
		Auth: authRaw,
		Account: authAccount{
			UID:      a.UID,
			Nickname: a.Nickname,
			Domain:   a.Domain,
			APIHost:  a.APIHost,
		},
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// List 返回全部凭据，按文件名排序（只看 gemini- 前缀）。
func (s *Store) List() ([]*Auth, error) {
	entries, err := os.ReadDir(s.authDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Auth
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		if !strings.HasPrefix(name, ChannelName+"-") {
			continue
		}
		a, err := s.Load(name)
		if err != nil {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AuthFile < out[j].AuthFile })
	return out, nil
}

// Delete 删除凭据文件。
func (s *Store) Delete(name string) error {
	name = strings.TrimSuffix(filepath.Base(strings.TrimSpace(name)), ".json")
	if name == "" {
		return errors.New("gemini: 凭据名不能为空")
	}
	err := os.Remove(s.Path(name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// FindByUID 按账号标识查凭据：兼容 uid / 文件基名 / 带前缀的 AuthName（与其它插件一致）。
func (s *Store) FindByUID(uid string) (*Auth, error) {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return nil, os.ErrNotExist
	}
	if list, err := s.List(); err == nil {
		for _, a := range list {
			if a.UID == uid || a.AuthFile == uid || AuthName(a.UID) == uid || AuthName(uid) == a.AuthFile {
				return a, nil
			}
		}
	}
	// 直接当文件名试一次（Load 自带 TrimSuffix 清洗）。
	if a, err := s.Load(uid); err == nil {
		return a, nil
	}
	if a, err := s.Load(AuthName(uid)); err == nil {
		return a, nil
	}
	return nil, os.ErrNotExist
}

// parseAuthFile 解析凭据文件，先试嵌套形再试扁平形。
func parseAuthFile(data []byte) (*Auth, error) {
	var nested authFile
	if err := json.Unmarshal(data, &nested); err == nil && len(nested.Auth) > 0 {
		a, err := decodeAuth(nested.Auth)
		if err != nil {
			return nil, err
		}
		if a.UID == "" {
			a.UID = nested.Account.UID
		}
		if a.Nickname == "" {
			a.Nickname = nested.Account.Nickname
		}
		if a.Domain == "" {
			a.Domain = nested.Account.Domain
		}
		if a.APIHost == "" {
			a.APIHost = nested.Account.APIHost
		}
		return a, nil
	}
	return decodeAuth(data)
}

// decodeAuth 解出凭据体并硬校验 accessToken。
func decodeAuth(raw json.RawMessage) (*Auth, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("凭据文件损坏: %v", err)
	}
	var a Auth
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("凭据文件损坏: %v", err)
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return nil, errors.New("凭据缺少 accessToken")
	}
	a.ExpiresAt = parseExpiresAt(probe["expiresAt"])
	return &a, nil
}

// parseExpiresAt 接受 Unix 秒（数字或字符串）与 RFC3339。
func parseExpiresAt(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return normalizeSec(n)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0
		}
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			return normalizeSec(v)
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// normalizeSec 把毫秒时间戳归一到秒。
func normalizeSec(v int64) int64 {
	if v > 1_000_000_000_000 {
		return v / 1000
	}
	return v
}

// sanitizeFileID 只保留 [A-Za-z0-9._@-]，其余替换为 '_'（uid 会进文件名）。
func sanitizeFileID(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '@':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// StreamError 是流式阶段的渠道错误（errors.As 可提取；Kind 走 errkind 全集）。
type StreamError struct {
	Kind   errkind.Kind
	Msg    string
	Status int
}

func (e *StreamError) Error() string { return e.Msg }
