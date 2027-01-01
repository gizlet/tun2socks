package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// A settings command finishes within commandBudget, inside the launcher's 20s timeout.
var commandBudget = 16 * time.Second

type localAPI struct {
	client *http.Client
	ctx    context.Context
}

func newLocalAPI(socket string) *localAPI {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return &localAPI{
		client: &http.Client{Transport: &http.Transport{DialContext: dial}},
		ctx:    context.Background(),
	}
}

func (l *localAPI) within(ctx context.Context) *localAPI {
	c := *l
	c.ctx = ctx
	return &c
}

var (
	errStopped = errors.New("tun2socks is not running")
	errLate    = errors.New("tun2socks did not answer in time")
)

func (l *localAPI) call(method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(l.ctx, method, "http://local-tun2socks.sock/api/v1/"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := l.client.Do(req)
	if err != nil {
		if l.ctx.Err() != nil {
			return errLate
		}
		var netErr *net.OpError
		if errors.As(err, &netErr) && netErr.Op == "dial" {
			return errStopped
		}
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		if l.ctx.Err() != nil {
			return errLate
		}
		return err
	}
	if res.StatusCode >= 300 {
		var problem struct {
			Error     string `json:"error"`
			LastError string `json:"last_error"`
		}
		if json.Unmarshal(data, &problem) == nil {
			if problem.Error != "" {
				return errors.New(problem.Error)
			}
			if problem.LastError != "" {
				return errors.New(problem.LastError)
			}
		}
		return errors.New(strings.TrimSpace(string(data)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (l *localAPI) status() (*StatusResponse, error) {
	var st StatusResponse
	return &st, l.call(http.MethodGet, "status", nil, &st)
}

func (l *localAPI) patchConfig(patch ConfigPatch) (*StatusResponse, error) {
	var st StatusResponse
	return &st, l.call(http.MethodPatch, "config", patch, &st)
}

func (l *localAPI) testProxy() (*ProbeResult, error) {
	var res ProbeResult
	return &res, l.call(http.MethodPost, "test", nil, &res)
}

type choiceOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type row struct {
	Type    string         `json:"type"`
	ID      string         `json:"id,omitempty"`
	Label   string         `json:"label"`
	Value   any            `json:"value,omitempty"`
	Display string         `json:"display,omitempty"`
	Body    string         `json:"body,omitempty"`
	Danger  bool           `json:"danger,omitempty"`
	Confirm string         `json:"confirm,omitempty"`
	Secret  bool           `json:"secret,omitempty"`
	Max     int            `json:"max,omitempty"`
	Options []choiceOption `json:"options,omitempty"`
}

type page struct {
	Rows    []row `json:"rows"`
	Refresh int   `json:"refresh"`
}

var texts = map[string][2]string{
	"sec.status":         {"Status", "状态"},
	"sec.proxy":          {"Proxy", "代理配置"},
	"sec.auth":           {"Authentication (optional)", "身份认证（选填）"},
	"sec.actions":        {"Actions", "操作"},
	"stopped":            {"tun2socks is stopped", "tun2socks 未运行"},
	"stopped.body":       {"Start the service to route traffic through the proxy. You can edit saved settings below.", "启动服务后即可接管流量。你也可以先编辑下方保存的配置。"},
	"start":              {"Start tun2socks", "启动 tun2socks"},
	"err.start":          {"tun2socks could not be started: ", "无法启动 tun2socks："},
	"unconfigured":       {"Not configured", "尚未配置"},
	"unconfigured.body":  {"Enter a SOCKS5, HTTP or HTTPS proxy below and turn on Enable proxy to route apps and games through tun-proxy0.", "在下方填写 SOCKS5、HTTP 或 HTTPS 代理并打开「启用代理」，全机应用、商店与游戏将经 tun-proxy0 自动走代理。"},
	"state":              {"State", "运行状态"},
	"state.active":       {"Running (tun-proxy0)", "运行中（tun-proxy0）"},
	"state.idle":         {"Idle", "未启用"},
	"state.error":        {"Error", "启动失败"},
	"current":            {"Active proxy", "当前代理"},
	"scope":              {"Traffic scope", "生效范围"},
	"scope.bypass_lan":   {"Public via proxy · LAN direct", "公网走代理 · 局域网直连"},
	"scope.all":          {"All networks via proxy", "全部网段走代理"},
	"notice.http":        {"TCP only", "仅转发 TCP"},
	"notice.http.body":   {"HTTP and HTTPS proxies route TCP through tun-proxy0; UDP skips TUN and uses the physical network directly. Use SOCKS5 for UDP game traffic.", "HTTP / HTTPS 代理仅将 TCP 送入 TUN，UDP 自动跳过 TUN 直连物理网络；需要 UDP 游戏加速请切换为 SOCKS5。"},
	"notice.all":         {"All networks mode", "全部网段模式"},
	"notice.all.body":    {"All subnets including your local LAN go through the proxy (SSH and Wi-Fi Access will be unreachable). Switch back to Bypass LAN or turn off Enable proxy anytime.", "除本机环回与代理服务器自身外，所有网段（含局域网）均走代理；SSH / 远程连接将不可用，可在本页随时切回或关闭。"},
	"notice.error":       {"Proxy error", "代理异常"},
	"notice.probe.ok":    {"Connection OK", "连接正常"},
	"notice.probe.fail":  {"Connection test failed", "连接测试失败"},
	"probe.ok.body":      {"%s %s — handshake %d ms, tunnel %d ms", "%s %s — 握手 %d ms，转发 %d ms"},
	"enabled":            {"Enable proxy", "启用代理"},
	"scheme":             {"Proxy type", "代理类型"},
	"host":               {"Server address", "服务器地址"},
	"port":               {"Port", "端口"},
	"route_mode":         {"Route scope", "路由网段"},
	"route.bypass_lan":   {"Bypass LAN", "剔除本地局域网"},
	"route.all":          {"All networks", "全部网段"},
	"username":           {"Username", "用户名"},
	"password":           {"Password", "密码"},
	"not_set":            {"Not set", "未填写"},
	"optional":           {"Optional", "选填"},
	"test":               {"Test connection", "测试连接"},
	"clear_auth":         {"Clear credentials", "清除账号密码"},
	"clear_auth.confirm": {"Remove the saved proxy username and password?", "清除已保存的代理用户名和密码？"},
	"version":            {"Version", "版本"},
	"err.stopped":        {"tun2socks is not running. Start it first.", "tun2socks 未运行，请先启动它。"},
	"err.late":           {"tun2socks did not answer in time. Try again.", "tun2socks 没有及时响应，请重试。"},
	"err.need_server":    {"Enter server address and port first.", "请先填写服务器地址和端口。"},
	"err.bad_host":       {"Enter a valid IP address or hostname.", "请输入有效的 IP 地址或域名。"},
	"err.bad_port":       {"Enter a port number from 1 to 65535.", "请输入 1 到 65535 之间的端口号。"},
	"err.bad_scheme":     {"Choose SOCKS5, HTTP or HTTPS.", "代理类型仅支持 SOCKS5、HTTP 或 HTTPS。"},
	"err.bad_route":      {"Choose Bypass LAN or All networks.", "路由网段仅支持剔除本地局域网或全部网段。"},
}

func text(lang, key string) string {
	t := texts[key]
	if strings.HasPrefix(lang, "zh") {
		return t[1]
	}
	return t[0]
}

// buildPage creates the settings page JSON model. When st is nil (daemon stopped),
// offlineCfg supplies the saved config so the user can still inspect or edit it.
func buildPage(lang string, st *StatusResponse, offlineCfg *PublicConfig) page {
	t := func(key string) string { return text(lang, key) }

	var cfg PublicConfig
	running := st != nil
	if running {
		cfg = st.Config
	} else if offlineCfg != nil {
		cfg = *offlineCfg
	} else {
		cfg = DefaultConfig().Redacted()
	}

	rows := []row{{Type: "section", Label: t("sec.status")}}
	refresh := 5

	if !running {
		rows = append(rows,
			row{Type: "notice", Label: t("stopped"), Body: t("stopped.body")},
			row{Type: "button", ID: "start", Label: t("start")},
		)
		refresh = 3
	} else {
		switch st.State {
		case stateActive:
			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			scopeKey := "scope.bypass_lan"
			if cfg.RouteMode == RouteAll {
				scopeKey = "scope.all"
			}
			rows = append(rows,
				row{Type: "info", Label: t("state"), Value: t("state.active")},
				row{Type: "info", Label: t("current"), Value: fmt.Sprintf("%s · %s", strings.ToUpper(cfg.Scheme), addr)},
				row{Type: "info", Label: t("scope"), Value: t(scopeKey)},
			)
		case stateError:
			rows = append(rows,
				row{Type: "info", Label: t("state"), Value: t("state.error")},
				row{Type: "notice", Label: t("notice.error"), Body: st.LastError},
			)
			refresh = 3
		default:
			rows = append(rows, row{Type: "info", Label: t("state"), Value: t("state.idle")})
			if cfg.Host == "" || cfg.Port == 0 {
				rows = append(rows, row{Type: "notice", Label: t("unconfigured"), Body: t("unconfigured.body")})
			}
		}

		if st.LastProbe != nil {
			p := st.LastProbe
			if p.OK {
				rows = append(rows, row{
					Type:  "notice",
					Label: t("notice.probe.ok"),
					Body:  fmt.Sprintf(t("probe.ok.body"), strings.ToUpper(p.Scheme), p.Address, p.HandshakeMS, p.TunnelMS),
				})
			} else {
				rows = append(rows, row{
					Type:  "notice",
					Label: t("notice.probe.fail"),
					Body:  p.Error,
				})
			}
		}
	}

	if cfg.RouteMode == RouteAll {
		rows = append(rows, row{Type: "notice", Label: t("notice.all"), Body: t("notice.all.body")})
	}
	if cfg.Scheme == SchemeHTTP || cfg.Scheme == SchemeHTTPS {
		rows = append(rows, row{Type: "notice", Label: t("notice.http"), Body: t("notice.http.body")})
	}

	portStr := ""
	portDisplay := t("not_set")
	if cfg.Port > 0 {
		portStr = strconv.Itoa(cfg.Port)
		portDisplay = portStr
	}
	hostDisplay := cfg.Host
	if hostDisplay == "" {
		hostDisplay = t("not_set")
	}
	userDisplay := cfg.Username
	if userDisplay == "" {
		userDisplay = t("optional")
	}
	passDisplay := t("optional")
	if cfg.HasPassword {
		passDisplay = "••••••••"
	}

	rows = append(rows,
		row{Type: "section", Label: t("sec.proxy")},
		row{Type: "toggle", ID: "enabled", Label: t("enabled"), Value: cfg.Enabled},
		row{
			Type:  "choice",
			ID:    "scheme",
			Label: t("scheme"),
			Value: cfg.Scheme,
			Options: []choiceOption{
				{Value: SchemeSocks5, Label: "SOCKS5"},
				{Value: SchemeHTTP, Label: "HTTP"},
				{Value: SchemeHTTPS, Label: "HTTPS"},
			},
		},
		row{Type: "text", ID: "host", Label: t("host"), Value: cfg.Host, Display: hostDisplay, Max: 253},
		row{Type: "text", ID: "port", Label: t("port"), Value: portStr, Display: portDisplay, Max: 5},
		row{
			Type:  "choice",
			ID:    "route_mode",
			Label: t("route_mode"),
			Value: cfg.RouteMode,
			Options: []choiceOption{
				{Value: RouteBypassLAN, Label: t("route.bypass_lan")},
				{Value: RouteAll, Label: t("route.all")},
			},
		},
		row{Type: "section", Label: t("sec.auth")},
		row{Type: "text", ID: "username", Label: t("username"), Value: cfg.Username, Display: userDisplay, Max: 128},
		row{Type: "text", ID: "password", Label: t("password"), Value: "", Display: passDisplay, Secret: true, Max: 128},
		row{Type: "section", Label: t("sec.actions")},
	)

	if running && cfg.Host != "" && cfg.Port > 0 {
		rows = append(rows, row{Type: "button", ID: "test", Label: t("test")})
	}
	if cfg.Username != "" || cfg.HasPassword {
		rows = append(rows, row{
			Type:    "button",
			ID:      "clear_auth",
			Label:   t("clear_auth"),
			Danger:  true,
			Confirm: t("clear_auth.confirm"),
		})
	}

	ver := packageVersion
	if tun2socksVersion != "" && tun2socksVersion != "unknown" {
		ver = fmt.Sprintf("%s (tun2socks %s)", packageVersion, tun2socksVersion)
	}
	rows = append(rows, row{Type: "info", Label: t("version"), Value: ver})

	return page{Rows: rows, Refresh: refresh}
}

var startService = func(ctx context.Context) error {
	gizlet, err := exec.LookPath("gizlet")
	if err != nil {
		gizlet = "/usr/bin/gizlet"
	}
	out, err := exec.CommandContext(ctx, gizlet, "service", "start", serviceID).CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
			return errors.New(strings.TrimPrefix(last, "gizlet: "))
		}
		return err
	}
	return nil
}

func runSettings(api *localAPI, stateDir, lang string, args []string, stdin io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandBudget)
	defer cancel()
	api = api.within(ctx)
	t := func(key string) string { return text(lang, key) }

	translateErr := func(err error) error {
		if err == nil {
			return nil
		}
		switch {
		case errors.Is(err, errStopped):
			return errors.New(t("err.stopped"))
		case errors.Is(err, errLate):
			return errors.New(t("err.late"))
		case strings.Contains(err.Error(), "server address and port are required"):
			return errors.New(t("err.need_server"))
		case strings.Contains(err.Error(), "invalid server address"), strings.Contains(err.Error(), "server address is too long"):
			return errors.New(t("err.bad_host"))
		case strings.Contains(err.Error(), "invalid port"):
			return errors.New(t("err.bad_port"))
		case strings.Contains(err.Error(), "invalid proxy scheme"):
			return errors.New(t("err.bad_scheme"))
		case strings.Contains(err.Error(), "invalid route_mode"):
			return errors.New(t("err.bad_route"))
		default:
			return err
		}
	}

	applyPatch := func(patch ConfigPatch) error {
		_, err := api.patchConfig(patch)
		if errors.Is(err, errStopped) && stateDir != "" {
			// Allow editing saved configuration even while the service is stopped.
			cfg, loadErr := loadConfig(stateDir)
			if loadErr != nil {
				cfg = DefaultConfig()
			}
			next, patchErr := cfg.ApplyPatch(patch)
			if patchErr != nil {
				return translateErr(patchErr)
			}
			return translateErr(saveConfig(stateDir, next))
		}
		return translateErr(err)
	}

	applyField := func(id, value string) error {
		switch id {
		case "enabled":
			on := value == "true"
			return applyPatch(ConfigPatch{Enabled: &on})
		case "scheme":
			v := strings.ToLower(strings.TrimSpace(value))
			return applyPatch(ConfigPatch{Scheme: &v})
		case "route_mode":
			v := strings.ToLower(strings.TrimSpace(value))
			return applyPatch(ConfigPatch{RouteMode: &v})
		case "host":
			v := strings.TrimSpace(value)
			return applyPatch(ConfigPatch{Host: &v})
		case "port":
			v := strings.TrimSpace(value)
			port := 0
			if v != "" {
				parsed, err := strconv.Atoi(v)
				if err != nil || parsed < 1 || parsed > 65535 {
					return errors.New(t("err.bad_port"))
				}
				port = parsed
			}
			return applyPatch(ConfigPatch{Port: &port})
		case "username":
			v := strings.TrimSpace(value)
			return applyPatch(ConfigPatch{Username: &v})
		case "password":
			return applyPatch(ConfigPatch{Password: &value})
		default:
			return fmt.Errorf("unknown settings field %q", id)
		}
	}

	switch {
	case len(args) == 1 && args[0] == "show":
		st, err := api.status()
		var offlineCfg *PublicConfig
		if errors.Is(err, errStopped) {
			st = nil
			if stateDir != "" {
				cfg, _ := loadConfig(stateDir)
				red := cfg.Redacted()
				offlineCfg = &red
			}
		} else if err != nil {
			return "", translateErr(err)
		}
		data, err := json.Marshal(buildPage(lang, st, offlineCfg))
		return string(data), err

	case len(args) == 2 && args[0] == "press" && args[1] == "start":
		if err := startService(ctx); err != nil {
			return "", errors.New(t("err.start") + err.Error())
		}
		return "", nil

	case len(args) == 2 && args[0] == "press" && args[1] == "test":
		res, err := api.testProxy()
		if err != nil {
			return "", translateErr(err)
		}
		if !res.OK {
			return "", errors.New(res.Error)
		}
		return "", nil

	case len(args) == 2 && args[0] == "press" && args[1] == "clear_auth":
		return "", applyPatch(ConfigPatch{ClearAuth: true})

	case len(args) == 2 && args[0] == "set-stdin":
		if stdin == nil {
			return "", errors.New("stdin is required for set-stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 4096))
		if err != nil {
			return "", err
		}
		return "", applyField(args[1], string(raw))

	case len(args) == 3 && args[0] == "set":
		if args[1] == "password" {
			return "", errors.New("pass passwords over stdin with 'settings set-stdin password' rather than process arguments")
		}
		return "", applyField(args[1], args[2])
	}
	return "", fmt.Errorf("unknown settings command %q", strings.Join(args, " "))
}
