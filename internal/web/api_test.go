package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gbdoctor/internal/diag"
	"gbdoctor/internal/sip"
)

// newTestServer 创建测试用 Server（报告目录指向临时目录，避免污染用户数据）
func newTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{
		hub:       NewHub(),
		version:   "test",
		reports:   make(map[string]*diag.ReportData),
		reportDir: t.TempDir(),
		cameras:   make(map[string]*sip.CameraSideRole),
	}
}

func TestValidateDeviceCode(t *testing.T) {
	cases := []struct {
		code string
		want string // "" = 合法；"len" = 长度错误；"digit" = 含非数字
	}{
		{"34020000001320000001", ""},
		{"", ""},
		{"3402000000132000000", "len"},
		{"340200000013200000011", "len"},
		{"340200000013200000x1", "digit"},
		{"3402-000000132000000", "digit"},
	}
	for _, c := range cases {
		err := validateDeviceCode(c.code)
		switch c.want {
		case "":
			if err != "" {
				t.Errorf("validateDeviceCode(%q) = %q, want empty", c.code, err)
			}
		case "len":
			if !strings.Contains(err, "20 位") {
				t.Errorf("validateDeviceCode(%q) = %q, want length error", c.code, err)
			}
		case "digit":
			if !strings.Contains(err, "数字") {
				t.Errorf("validateDeviceCode(%q) = %q, want digit error", c.code, err)
			}
		}
	}
}

func TestXmlEscapeStr(t *testing.T) {
	in := `<Device ID="1">&'x`
	want := "&lt;Device ID=&quot;1&quot;&gt;&amp;&apos;x"
	if got := xmlEscapeStr(in); got != want {
		t.Errorf("xmlEscapeStr() = %q, want %q", got, want)
	}
}

func TestSecurityMiddlewareToken(t *testing.T) {
	t.Setenv("GBDOCTOR_WEB_TOKEN", "secret")
	s := newTestServer(t)
	h := s.securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 无令牌 → 401
	req := httptest.NewRequest("POST", "/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: code = %d, want 401", rec.Code)
	}

	// 错误令牌 → 401
	req = httptest.NewRequest("POST", "/api/status", nil)
	req.Header.Set("X-GBDoctor-Token", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: code = %d, want 401", rec.Code)
	}

	// 正确令牌 → 200
	req = httptest.NewRequest("POST", "/api/status", nil)
	req.Header.Set("X-GBDoctor-Token", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("correct token: code = %d, want 200", rec.Code)
	}

	// 静态资源不拦截（无令牌 → 放行）
	req = httptest.NewRequest("GET", "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("static path with no token: code = %d, want 200", rec.Code)
	}

	// WebSocket 用 query token：不应返回 401（Upgrade 失败返回其它码属正常）
	req = httptest.NewRequest("GET", "/ws?token=secret", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Errorf("ws with query token: got 401, want non-401")
	}
}

func TestSecurityMiddlewareOrigin(t *testing.T) {
	s := newTestServer(t)
	h := s.securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 跨站 Origin → 403
	req := httptest.NewRequest("POST", "/api/status", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	req.Host = "localhost:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin: code = %d, want 403", rec.Code)
	}

	// 同源 Origin → 放行
	req = httptest.NewRequest("POST", "/api/status", nil)
	req.Header.Set("Origin", "http://localhost:8080")
	req.Host = "localhost:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("same-origin: code = %d, want 200", rec.Code)
	}
}

func TestSecurityMiddlewareContentType(t *testing.T) {
	s := newTestServer(t)
	h := s.securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// JSON API 用表单 Content-Type → 415
	req := httptest.NewRequest("POST", "/api/check", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("form content-type: code = %d, want 415", rec.Code)
	}

	// multipart 上传 pcap → 放行
	req = httptest.NewRequest("POST", "/api/pcap", strings.NewReader("--x"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnsupportedMediaType {
		t.Errorf("multipart pcap upload: got 415, want allowed")
	}
}

func TestHandleStatusEmpty(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("GET", "/api/status", nil)
	rec := httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleStatus: code = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("handleStatus body not JSON: %v", err)
	}
	// 无 role 时 sipsim_up 必须为 false
	if v, ok := body["sipsim_up"].(bool); !ok || v {
		t.Errorf("handleStatus sipsim_up = %v, want false", body["sipsim_up"])
	}
}

func TestHandleReportsEmpty(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("GET", "/api/reports", nil)
	rec := httptest.NewRecorder()
	s.handleReportList(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleReportList: code = %d, want 200", rec.Code)
	}
	var list []any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("handleReportList body not JSON array: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("handleReportList len = %d, want 0", len(list))
	}
}

func TestReportPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rp := &diag.ReportData{
		ReportID: "GBD-test-0001",
		DeviceID: "34020000001320000001",
		Score:    88,
	}
	data, err := json.Marshal(rp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rp.ReportID+".json"), data, 0644); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		hub:       NewHub(),
		version:   "test",
		reports:   make(map[string]*diag.ReportData),
		reportDir: dir,
		cameras:   make(map[string]*sip.CameraSideRole),
	}
	s.loadPersistedReports()
	if _, ok := s.reports[rp.ReportID]; !ok {
		t.Errorf("loadPersistedReports: report %s not loaded", rp.ReportID)
	}
}

func TestReadAllLimit(t *testing.T) {
	// readAll 内部用 io.LimitReader + 上限检查，超限应返回错误而非 OOM
	huge := strings.Repeat("x", (50<<20)+1)
	_, err := readAll(strings.NewReader(huge), 50<<20)
	if err == nil {
		t.Errorf("readAll(oversize) = nil error, want limit error")
	}
}
