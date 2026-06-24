package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	uploadUser   = "uploader"
	uploadPass   = "upload123"
	downloadUser = "downloader"
	downloadPass = "download123"
	listenPort   = ":8090"
)

func init() {
	// Environment variables override ldflags-set defaults
	if v := os.Getenv("UPLOAD_USER"); v != "" {
		uploadUser = v
	}
	if v := os.Getenv("UPLOAD_PASS"); v != "" {
		uploadPass = v
	}
	if v := os.Getenv("DOWNLOAD_USER"); v != "" {
		downloadUser = v
	}
	if v := os.Getenv("DOWNLOAD_PASS"); v != "" {
		downloadPass = v
	}
	if v := os.Getenv("FS_PORT"); v != "" {
		if !strings.HasPrefix(v, ":") {
			v = ":" + v
		}
		listenPort = v
	}
}

// -------------------------------------------------------
// Directories
// -------------------------------------------------------

var homeDir = os.Getenv("HOME")

var (
	uploadDir = filepath.Join(homeDir, "Desktop", "uploads")
	publicDir = filepath.Join(homeDir, "Desktop", "public")
)

// -------------------------------------------------------
// Session store
// -------------------------------------------------------

type Session struct {
	Role    string
	Expires time.Time
}

var (
	sessions   = make(map[string]Session)
	sessionsMu sync.RWMutex
)

func createSession(role string) string {
	token := fmt.Sprintf("%d-%s-%d", time.Now().UnixNano(), role, os.Getpid())
	sessionsMu.Lock()
	sessions[token] = Session{
		Role:    role,
		Expires: time.Now().Add(8 * time.Hour),
	}
	sessionsMu.Unlock()
	return token
}

func getSession(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie("session")
	if err != nil {
		return Session{}, false
	}
	sessionsMu.RLock()
	s, ok := sessions[cookie.Value]
	sessionsMu.RUnlock()
	if !ok || time.Now().After(s.Expires) {
		return Session{}, false
	}
	return s, true
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		MaxAge:   28800,
		SameSite: http.SameSiteLaxMode,
		// If you're behind HTTPS, you may want Secure: true
	})
}

func requireRole(r *http.Request, role string) bool {
	s, ok := getSession(r)
	return ok && s.Role == role
}

// -------------------------------------------------------
// Public files registry (per-file public toggle for /public page)
// -------------------------------------------------------

var (
	publicFiles   = make(map[string]bool) // filename -> true if public
	publicFilesMu sync.RWMutex
)

func isPublic(name string) bool {
	publicFilesMu.RLock()
	v := publicFiles[name]
	publicFilesMu.RUnlock()
	return v
}

func setPublic(name string, pub bool) {
	publicFilesMu.Lock()
	if pub {
		publicFiles[name] = true
	} else {
		delete(publicFiles, name)
	}
	publicFilesMu.Unlock()
}

// Persist public files list to a simple flat file
var publicListFile = filepath.Join(uploadDir, ".public")

func savePublicList() {
	publicFilesMu.RLock()
	defer publicFilesMu.RUnlock()
	var sb strings.Builder
	for k := range publicFiles {
		sb.WriteString(k)
		sb.WriteByte('\n')
	}
	_ = os.WriteFile(publicListFile, []byte(sb.String()), 0644)
}

func loadPublicList() {
	data, err := os.ReadFile(publicListFile)
	if err != nil {
		return
	}
	publicFilesMu.Lock()
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			publicFiles[line] = true
		}
	}
	publicFilesMu.Unlock()
}

// -------------------------------------------------------
// Upload state - tracks chunked uploads
// -------------------------------------------------------

type UploadState struct {
	Filename    string
	TotalSize   int64
	TotalChunks int64
	Received    int64
	ChunksDone  int64
	FilePath    string
	Done        bool
	Cancelled   bool
	Error       string
	mu          sync.Mutex
}

var (
	uploads   = make(map[string]*UploadState)
	uploadsMu sync.RWMutex
)

// -------------------------------------------------------
// Public directory sync job (copy/remove all files to/from publicDir)
// -------------------------------------------------------

type PublicSyncJob struct {
	ID         string
	Action     string // "copy" or "remove"
	Running    bool
	Error      string
	TotalFiles int64
	DoneFiles  int64
	TotalBytes int64
	DoneBytes  int64 // updated atomically
	Started    time.Time
	Finished   time.Time
}

var (
	publicJob   *PublicSyncJob
	publicJobMu sync.Mutex
)

// -------------------------------------------------------
// File info helper
// -------------------------------------------------------

type FileInfo struct {
	Name   string
	Size   int64
	Public bool
}

func listFiles() []FileInfo {
	entries, err := os.ReadDir(uploadDir)
	if err != nil {
		return nil
	}
	var files []FileInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue // skip hidden/temp files
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, FileInfo{
			Name:   n,
			Size:   info.Size(),
			Public: isPublic(n),
		})
	}
	return files
}

// -------------------------------------------------------
// Helpers
// -------------------------------------------------------

func humanSize(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func secureCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var funcMap = template.FuncMap{
	"humanSize": humanSize,
}

func renderTemplate(w http.ResponseWriter, tmplStr string, data interface{}) {
	tmpl, err := template.New("t").Funcs(funcMap).Parse(tmplStr)
	if err != nil {
		http.Error(w, "template error: "+err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		log.Println("render error:", err)
	}
}

func jsonErr(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

func safeName(name string) string {
	name = filepath.Base(name)
	if name == "." || name == "" {
		return ""
	}
	if strings.ContainsAny(name, "/\\") {
		return ""
	}
	return name
}

func safePathInDir(dir, name string) (string, bool) {
	name = safeName(name)
	if name == "" {
		return "", false
	}
	p := filepath.Join(dir, name)
	absDir, _ := filepath.Abs(dir)
	absP, _ := filepath.Abs(p)
	if !strings.HasPrefix(absP, absDir+string(os.PathSeparator)) {
		return "", false
	}
	return p, true
}

func safeFilePath(name string) (string, bool) {
	return safePathInDir(uploadDir, name)
}

func safePublicPath(name string) (string, bool) {
	return safePathInDir(publicDir, name)
}

func requestBaseURL(r *http.Request) string {
	// Honor reverse proxy headers if present
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xfproto := r.Header.Get("X-Forwarded-Proto"); xfproto != "" {
		// may contain "https, http"
		scheme = strings.TrimSpace(strings.Split(xfproto, ",")[0])
	}
	host := r.Host
	if xfhost := r.Header.Get("X-Forwarded-Host"); xfhost != "" {
		host = strings.TrimSpace(strings.Split(xfhost, ",")[0])
	}
	return scheme + "://" + host
}

// contentDispositionAttachment sets a Content-Disposition header that most
// download managers understand, including UTF-8 filenames (filename*).
func contentDispositionAttachment(filename string) string {
	fallback := filename
	fallback = strings.ReplaceAll(fallback, `\`, `_`)
	fallback = strings.ReplaceAll(fallback, `"`, `_`)
	utf8 := url.PathEscape(filename) // RFC 5987-ish safe escaping
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, utf8)
}

// -------------------------------------------------------
// Storage info (shown on login pages)
// -------------------------------------------------------

type StorageView struct {
	Stored   string // stored by this app (uploads + public copies)
	DiskUsed string
	DiskFree string
	DiskTotal string
}

func dirUsageBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total
}

func diskStats(path string) (total, free, used int64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, err
	}
	bsize := int64(st.Bsize)
	total = int64(st.Blocks) * bsize
	free = int64(st.Bavail) * bsize // available to non-root
	used = total - free
	return total, free, used, nil
}

func getStorageView() StorageView {
	appUsed := dirUsageBytes(uploadDir) + dirUsageBytes(publicDir)

	total, free, used, err := diskStats(uploadDir)
	if err != nil || total <= 0 {
		return StorageView{
			Stored: humanSize(appUsed),
			DiskUsed: "(n/a)",
			DiskFree: "(n/a)",
			DiskTotal: "(n/a)",
		}
	}
	return StorageView{
		Stored:    humanSize(appUsed),
		DiskUsed:  humanSize(used),
		DiskFree:  humanSize(free),
		DiskTotal: humanSize(total),
	}
}

// -------------------------------------------------------
// SHA-256 hash cache (to avoid re-hashing on every refresh)
// -------------------------------------------------------

type HashEntry struct {
	Size    int64
	ModTime time.Time
	Sum     string
}

var (
	hashCache = make(map[string]HashEntry) // filename -> hash entry
	hashMu    sync.RWMutex
)

func sha256OfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// getFileSHA256Cached returns the sha256 for a file in uploads/, caching by (size, modtime).
func getFileSHA256Cached(name string) (string, error) {
	fpath, ok := safeFilePath(name)
	if !ok {
		return "", fmt.Errorf("bad filename")
	}

	st, err := os.Stat(fpath)
	if err != nil {
		return "", err
	}

	hashMu.RLock()
	if e, ok := hashCache[name]; ok && e.Size == st.Size() && e.ModTime.Equal(st.ModTime()) {
		hashMu.RUnlock()
		return e.Sum, nil
	}
	hashMu.RUnlock()

	sum, err := sha256OfFile(fpath)
	if err != nil {
		return "", err
	}

	hashMu.Lock()
	hashCache[name] = HashEntry{Size: st.Size(), ModTime: st.ModTime(), Sum: sum}
	hashMu.Unlock()

	return sum, nil
}

func dropHashCache(name string) {
	hashMu.Lock()
	delete(hashCache, name)
	hashMu.Unlock()
}

// -------------------------------------------------------
// HTML Templates
// -------------------------------------------------------

const sapHorizonCSS = `
@font-face{font-family:"72";src:url("https://sapui5.hana.ondemand.com/resources/sap/ui/core/themes/sap_horizon/fonts/72-Regular.woff2") format("woff2");font-weight:400}
@font-face{font-family:"72";src:url("https://sapui5.hana.ondemand.com/resources/sap/ui/core/themes/sap_horizon/fonts/72-Bold.woff2") format("woff2");font-weight:700}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:"72",sans-serif;-webkit-font-smoothing:antialiased;min-height:100vh;background:#f3f4f5;color:#191c1d}
`

const sapLoginCSS = `
body{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px}
.card{width:100%;max-width:420px;background:#fff;border:1px solid #c1c6d7;border-radius:12px;padding:40px 32px 36px;box-shadow:0 4px 24px rgba(0,0,0,0.06);animation:fadeSlideUp 0.5s ease-out}
@keyframes fadeSlideUp{from{opacity:0;transform:translateY(24px)}to{opacity:1;transform:translateY(0)}}
h1{font-size:20px;font-weight:700;color:#191c1d;text-align:center;margin-bottom:24px}
label{display:block;color:#191c1d;font-size:14px;font-weight:700;margin-bottom:8px}
.input-wrap{position:relative;margin-bottom:24px}
.input-wrap .material-symbols-outlined{position:absolute;left:14px;top:50%;transform:translateY(-50%);color:#727786;font-size:20px;pointer-events:none}
input[type=text],input[type=password]{width:100%;padding:12px 14px 12px 44px;background:#fff;border:1px solid #c1c6d7;border-radius:8px;color:#191c1d;font-size:14px;font-family:"72",sans-serif;outline:none;transition:border-color 0.2s,box-shadow 0.2s}
input:focus{border-color:#0058c2;box-shadow:0 0 0 2px rgba(0,88,194,0.15)}
input::placeholder{color:#727786}
.btn-primary{width:100%;padding:14px;background:#0058c2;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;font-family:"72",sans-serif;cursor:pointer;transition:background 0.2s,transform 0.1s;margin-bottom:12px}
.btn-primary:hover{background:#004396}
.btn-primary:active{transform:scale(0.98)}
.btn-outline{width:100%;padding:14px;background:#fff;color:#0058c2;border:2px solid #0058c2;border-radius:8px;font-size:14px;font-weight:700;font-family:"72",sans-serif;cursor:pointer;transition:background 0.2s,transform 0.1s;text-decoration:none;display:block;text-align:center}
.btn-outline:hover{background:#f0f5ff}
.btn-outline:active{transform:scale(0.98)}
.err{background:#ffdad6;color:#93000a;padding:12px 16px;border-radius:8px;font-size:13px;margin-bottom:20px;border:1px solid rgba(147,0,10,0.15);animation:shake 0.4s ease}
@keyframes shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-6px)}40%{transform:translateX(6px)}60%{transform:translateX(-4px)}80%{transform:translateX(4px)}}
.footer{margin-top:32px;color:#727786;font-size:12px;text-align:center;animation:fadeSlideUp 0.5s ease-out 0.2s backwards}
.storage-info{margin-top:16px;padding:12px 16px;background:#f3f4f5;border-radius:8px;font-size:12px;color:#727786;line-height:1.6}
.storage-info strong{color:#4f6072}
`

const loginHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign In</title>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet">
<style>` + sapHorizonCSS + sapLoginCSS + `</style>
</head>
<body>
<div class="card">
  <h1>Sign In</h1>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="POST" action="/login">
    <label>Username</label>
    <div class="input-wrap">
      <span class="material-symbols-outlined">person</span>
      <input type="text" name="username" placeholder="Enter your username" autocomplete="off" required autofocus>
    </div>
    <label>Password</label>
    <div class="input-wrap">
      <span class="material-symbols-outlined">lock</span>
      <input type="password" name="password" placeholder="Enter password" required>
    </div>
    <button type="submit" class="btn-primary">Sign In</button>
  </form>
</div>
<div class="footer">&copy; 2026 Symbiosis Systems</div>
</body>
</html>`

// Upload page includes:
// - multi-file queue upload (auto-start on file select)
// - new "copy/remove all files to public directory" button + progress bar + urls.txt link
const uploadHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Upload Files</title>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet">
<style>` + sapHorizonCSS + `
header{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;padding:0 16px;background:#1c2d3d;height:56px;border-bottom:1px solid rgba(255,255,255,0.1)}
header h1{color:#fff;font-size:18px;font-weight:700}
header button{border-radius:8px;border:1px solid rgba(255,255,255,0.2);background:transparent;color:#fff;padding:8px 14px;font-size:13px;font-family:"72",sans-serif;font-weight:700;cursor:pointer;transition:background 0.2s;display:flex;align-items:center;gap:6px}
header button:hover{background:rgba(255,255,255,0.1)}
main{max-width:640px;margin:0 auto;padding:20px 16px 24px}
.section{background:#fff;border:1px solid #c1c6d7;border-radius:8px;padding:16px;box-shadow:0 1px 4px rgba(0,0,0,0.04);margin-bottom:16px}
.section h2{font-size:18px;font-weight:700;color:#191c1d;margin-bottom:12px}
.section h3{font-size:12px;font-weight:700;color:#4f6072;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:12px}
input[type=file]{display:block;width:100%;background:#f3f4f5;border:2px dashed #c1c6d7;color:#191c1d;padding:24px 16px;border-radius:8px;font-family:"72",sans-serif;font-size:13px;margin-bottom:12px;cursor:pointer;transition:border-color 0.2s,background 0.2s;text-align:center}
input[type=file]:hover{border-color:#0058c2;background:#f0f5ff}
.btn-upload{width:100%;height:40px;background:#1c2d3d;color:#fff;border:none;border-radius:8px;font-size:13px;font-weight:700;font-family:"72",sans-serif;cursor:pointer;transition:background 0.2s,transform 0.1s;display:flex;align-items:center;justify-content:center;gap:8px}
.btn-upload:hover{background:#2a3f52}
.btn-upload:active{transform:scale(0.98)}
.btn-upload:disabled{background:#c1c6d7;color:#727786;cursor:default;transform:none}
.btn-cancel{display:flex;align-items:center;gap:4px;background:none;border:none;color:#ba1a1a;font-size:12px;font-weight:700;font-family:"72",sans-serif;cursor:pointer;padding:6px 0}
.btn-cancel:hover{text-decoration:underline}
.btn-delete{background:none;border:none;color:#727786;cursor:pointer;padding:6px;border-radius:50%;transition:background 0.15s,color 0.15s}
.btn-delete:hover{background:#ffdad6;color:#ba1a1a}
.btn-pub{background:none;border:none;cursor:pointer;padding:6px;border-radius:50%;transition:background 0.15s;color:#727786}
.btn-pub:hover{background:#e7f0ff;color:#0058c2}
.btn-puball{width:100%;height:40px;border:2px solid #0058c2;background:#fff;color:#0058c2;border-radius:8px;font-size:13px;font-weight:700;font-family:"72",sans-serif;cursor:pointer;transition:background 0.2s,transform 0.1s;display:flex;align-items:center;justify-content:center;gap:8px}
.btn-puball:hover{background:#f0f5ff}
.btn-puball:active{transform:scale(0.98)}
.btn-puball:disabled{border-color:#c1c6d7;color:#727786;background:#f3f4f5;cursor:default;transform:none}
.bar-wrap{background:#edeeef;border:1px solid #c1c6d7;height:20px;border-radius:4px;margin-top:10px;margin-bottom:4px;display:none;position:relative;overflow:hidden}
.bar{background:#0058c2;height:100%;width:0%;border-radius:3px;transition:width 0.3s}
.bar.blue{background:#0058c2}
.bar-pct{position:absolute;top:0;left:0;right:0;text-align:center;font-size:10px;font-weight:700;line-height:20px;color:#fff;text-shadow:0 0 3px rgba(0,0,0,0.3)}
.bar-name{font-size:12px;color:#727786;margin-bottom:6px;word-break:break-all}
.msglist{margin-top:8px}
.msg{font-size:13px;margin-top:4px;word-break:break-all;color:#191c1d}
.done{color:#22c55e}
.fail{color:#ba1a1a}
.warn{color:#e76500}
.item{padding:10px 0;border-bottom:1px solid #edeeef;font-size:13px}
.item:last-child{border-bottom:none}
.item-top{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px}
.item-name{word-break:break-all;flex:1;margin-right:6px;font-weight:700;color:#191c1d}
.item-btns{display:flex;gap:2px;flex-shrink:0;flex-wrap:wrap}
.item-meta{font-size:12px;color:#727786;margin-top:4px}
.pub-badge{color:#0058c2;font-size:11px;font-weight:700;margin-left:6px}
.pub-link{font-size:11px;color:#0058c2;word-break:break-all;margin-top:4px}
.pub-link a{color:#0058c2}
.hr{border-top:1px solid #edeeef;margin:16px 0}
.small{font-size:12px;color:#727786;word-break:break-all;margin-top:8px}
.small a{color:#0058c2}
.info-text{font-size:12px;color:#727786;margin-top:6px}
.pub-url-box{padding:10px 14px;background:#f3f4f5;border-radius:8px;border:1px solid #edeeef;margin-top:8px}
.pub-url-box .label{font-size:11px;font-weight:700;color:#4f6072;display:flex;align-items:center;gap:4px;margin-bottom:4px}
.pub-url-box code{display:block;font-size:13px;color:#0058c2;word-break:break-all;margin-bottom:4px}
.pub-url-box a{color:#0058c2;font-size:12px;font-weight:700;text-decoration:none;display:flex;align-items:center;gap:4px}
.pub-url-box a:hover{text-decoration:underline}
.material-symbols-outlined{font-variation-settings:'FILL' 0,'wght' 400,'GRAD' 0,'opsz' 24}
.storage-bar{background:#1c2d3d;color:#c1c6d7;padding:8px 16px;font-size:12px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;border-bottom:1px solid rgba(255,255,255,0.08)}
.storage-bar strong{color:#fff}
.drop-zone{width:100%;background:#f8f9fa;border:2px dashed #c1c6d7;border-radius:12px;padding:40px 16px;cursor:pointer;transition:border-color 0.25s,background 0.25s,transform 0.15s;text-align:center;margin-bottom:12px;user-select:none}
.drop-zone:hover{border-color:#0058c2;background:#f0f5ff}
.drop-zone.drag-over{border-color:#0058c2;background:#e0ecff;transform:scale(1.01)}
.drop-icon{font-size:40px!important;color:#0058c2;display:block;margin:0 auto 8px}
.drop-text{font-size:14px;font-weight:700;color:#191c1d;margin-bottom:4px}
.drop-hint{font-size:12px;color:#727786}
.spinner-wrap{display:inline-flex;align-items:center;gap:6px}
.spinner{width:16px;height:16px;border:2px solid #c1c6d7;border-top-color:#0058c2;border-radius:50%;animation:spin 0.6s linear infinite;display:inline-block}
@keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<header>
  <h1>File Uploader</h1>
  <form method="POST" action="/logout" style="display:inline">
    <button type="submit"><span class="material-symbols-outlined" style="font-size:18px">logout</span> Logout</button>
  </form>
</header>

<div class="storage-bar">
  <span class="material-symbols-outlined" style="font-size:16px">storage</span>
  <strong>Storage:</strong> {{.Storage.Stored}} &mdash;
  <strong>Disk:</strong> {{.Storage.DiskUsed}} used / {{.Storage.DiskTotal}} total &mdash;
  <strong>Free:</strong> {{.Storage.DiskFree}}
</div>

<main>
<div class="section">
  <h2>Upload Assets</h2>
  <input type="file" id="fileinput" multiple style="display:none">
  <div class="drop-zone" id="dropzone">
    <span class="material-symbols-outlined drop-icon">cloud_upload</span>
    <div class="drop-text">Click to select files or drag &amp; drop</div>
    <div class="drop-hint">Files sent in 10MB chunks &mdash; any size supported</div>
  </div>

  <div class="bar-wrap" id="barwrap">
    <div class="bar" id="bar"></div>
    <div class="bar-pct" id="barpct">0%</div>
  </div>
  <div class="bar-name" id="barname"></div>
  <div id="cancelrow" style="display:none;margin-top:6px">
    <button class="btn-cancel" onclick="cancelUpload()"><span class="material-symbols-outlined" style="font-size:16px">cancel</span> Cancel Upload</button>
  </div>
  <div class="msglist" id="msglist"></div>

  <div class="hr"></div>

  <button class="btn-puball" id="pubsyncbtn" onclick="togglePublicDir()"><span class="material-symbols-outlined" style="font-size:18px">drive_file_move</span> Move files to public directory</button>
  <div class="pub-url-box">
    <div class="label"><span class="material-symbols-outlined" style="font-size:14px">link</span> Public Base URL</div>
    <code id="pubbase">{{.PublicBaseURL}}/pub/</code>
    <a href="#" id="urlslink" onclick="downloadUrlsTxt();return false;" style="cursor:pointer"><span class="material-symbols-outlined" style="font-size:14px">description</span> <span id="urlstext">urls.txt</span></a>
    <a href="#" id="sha256link" onclick="downloadSha256Txt();return false;" style="cursor:pointer;margin-top:6px"><span class="material-symbols-outlined" style="font-size:14px">fingerprint</span> <span id="sha256text">sha256.txt</span></a>
  </div>

  <div class="bar-wrap" id="pubbarwrap">
    <div class="bar blue" id="pubbar"></div>
    <div class="bar-pct" id="pubbarpct">0%</div>
  </div>
  <div class="bar-name" id="pubbarname"></div>
  <div class="msglist" id="pubmsglist"></div>
</div>

<div class="section">
  <h2>Uploaded Files</h2>
  <div id="filelist">{{.FileListHTML}}</div>
</div>
</main>

<script>
var CHUNK_SIZE = 10 * 1024 * 1024;

// upload queue state
var queue      = [];
var busy       = false;
var cancelled  = false;
var currentXHR = null;
var currentID  = null;

// public sync state
var pubActive  = false;
var pubRunning = false;
var pubTimer   = null;

function addMsg(text, cls) {
  var d = document.createElement('div');
  d.className = 'msg' + (cls ? ' ' + cls : '');
  d.textContent = text;
  document.getElementById('msglist').appendChild(d);
  return d;
}

function addPubMsg(text, cls) {
  var d = document.createElement('div');
  d.className = 'msg' + (cls ? ' ' + cls : '');
  d.textContent = text;
  document.getElementById('pubmsglist').appendChild(d);
  return d;
}

function setBar(pct) {
  var p = Math.min(100, Math.max(0, pct));
  document.getElementById('bar').style.width = p + '%';
  document.getElementById('barpct').textContent = Math.round(p) + '%';
}

function showBar(v) {
  document.getElementById('barwrap').style.display = v ? 'block' : 'none';
  document.getElementById('cancelrow').style.display = v ? 'block' : 'none';
}

function setPubBar(pct) {
  var p = Math.min(100, Math.max(0, pct));
  document.getElementById('pubbar').style.width = p + '%';
  document.getElementById('pubbarpct').textContent = Math.round(p) + '%';
}

function showPubBar(v) {
  document.getElementById('pubbarwrap').style.display = v ? 'block' : 'none';
}

function setPubBtn() {
  var btn = document.getElementById('pubsyncbtn');
  if (pubRunning) {
    btn.textContent = 'working...';
    btn.disabled = true;
    return;
  }
  btn.disabled = false;
  btn.innerHTML = pubActive ? '<span class="material-symbols-outlined" style="font-size:18px">drive_file_move</span> Move files back from public directory' : '<span class="material-symbols-outlined" style="font-size:18px">drive_file_move</span> Move files to public directory';
}

// Drag-and-drop + click-to-select
window.addEventListener('DOMContentLoaded', function () {
  var inp = document.getElementById('fileinput');
  var zone = document.getElementById('dropzone');

  zone.addEventListener('click', function() { inp.click(); });
  inp.addEventListener('change', function () {
    if (this.files && this.files.length > 0) startUpload();
  });

  zone.addEventListener('dragover', function(e) { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragleave', function(e) { e.preventDefault(); zone.classList.remove('drag-over'); });
  zone.addEventListener('drop', function(e) {
    e.preventDefault();
    zone.classList.remove('drag-over');
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      inp.files = e.dataTransfer.files;
      startUpload();
    }
  });

  refreshPublicStatus();
});

// ---------------- Upload queue (one file at a time) ----------------

function startUpload() {
  if (busy) return;
  var inp = document.getElementById('fileinput');
  if (!inp.files || inp.files.length === 0) {
    alert('Select at least one file.');
    return;
  }
  queue = [];
  for (var i = 0; i < inp.files.length; i++) queue.push(inp.files[i]);

  // Allow selecting the same file(s) again later (ensures "change" fires)
  inp.value = '';

  cancelled = false;
  document.getElementById('msglist').innerHTML = '';
  busy = true;
  nextFile();
}

function cancelUpload() {
  if (!busy) return;
  cancelled = true;
  if (currentXHR) { currentXHR.abort(); currentXHR = null; }

  // Tell server to cancel and clean up temp file
  if (currentID) {
    var x = new XMLHttpRequest();
    x.open('POST','/upload/cancel?id=' + encodeURIComponent(currentID), true);
    x.send();
    currentID = null;
  }
  showBar(false);
  document.getElementById('barname').textContent = '';
  busy = false;
  queue = [];

  addMsg('Upload cancelled.', 'warn');
}

function nextFile() {
  if (cancelled || queue.length === 0) {
    busy = false;
    cancelled = false;

    if (queue.length === 0 && !cancelled) {
      document.getElementById('barname').textContent = 'All done!';
      showBar(false);
      setTimeout(refreshList, 800);
    }
    return;
  }
  uploadFile(queue.shift());
}

function uploadFile(file) {
  var totalChunks = Math.ceil(file.size / CHUNK_SIZE) || 1;
  var row = addMsg(file.name + ' — starting...', '');
  document.getElementById('barname').textContent = file.name;
  showBar(true);
  setBar(0);

  var xhr = new XMLHttpRequest();
  currentXHR = xhr;
  xhr.open('POST', '/upload/start', true);
  xhr.setRequestHeader('Content-Type','application/x-www-form-urlencoded');

  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (cancelled) return;
    if (xhr.status !== 200) {
      row.textContent = '✗ ' + file.name + ' (start failed: ' + xhr.status + ')';
      row.className = 'msg fail';
      nextFile();
      return;
    }
    var resp;
    try { resp = JSON.parse(xhr.responseText); }
    catch(e) {
      row.textContent = '✗ ' + file.name + ' (bad json)';
      row.className = 'msg fail';
      nextFile();
      return;
    }
    currentID = resp.id;
    sendChunk(file, resp.id, 0, totalChunks, row);
  };
  xhr.onerror = function() {
    if (cancelled) return;
    row.textContent = '✗ ' + file.name + ' (network error)';
    row.className = 'msg fail';
    nextFile();
  };
  xhr.send(
    'filename='     + encodeURIComponent(file.name) +
    '&size='        + encodeURIComponent(file.size) +
    '&totalchunks=' + encodeURIComponent(totalChunks)
  );
}

function sendChunk(file, id, chunkIndex, totalChunks, row) {
  if (cancelled) return;

  var start = chunkIndex * CHUNK_SIZE;
  var end   = Math.min(start + CHUNK_SIZE, file.size);
  var blob  = file.slice(start, end);

  var xhr = new XMLHttpRequest();
  currentXHR = xhr;
  xhr.open('POST',
    '/upload/chunk' +
    '?id='    + encodeURIComponent(id) +
    '&index=' + encodeURIComponent(chunkIndex) +
    '&total=' + encodeURIComponent(totalChunks),
    true
  );
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');

  if (xhr.upload) {
    xhr.upload.onprogress = function(e) {
      if (cancelled) return;
      if (e.lengthComputable && e.total > 0) {
        var done = chunkIndex / totalChunks;
        var cur  = (e.loaded / e.total) / totalChunks;
        var pct  = (done + cur) * 100;
        setBar(pct);
        row.textContent = file.name + ' — chunk ' + (chunkIndex + 1) +
          '/' + totalChunks + ' (' + Math.round(pct) + '%)';
      }
    };
  }

  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (cancelled) return;
    if (xhr.status !== 200) {
      row.textContent = '✗ ' + file.name + ' chunk ' + (chunkIndex+1) +
        ' failed: ' + (xhr.responseText || xhr.status);
      row.className = 'msg fail';
      nextFile();
      return;
    }
    var next = chunkIndex + 1;
    if (next >= totalChunks) finalise(file, id, row);
    else sendChunk(file, id, next, totalChunks, row);
  };
  xhr.onerror = function() {
    if (cancelled) return;
    row.textContent = '✗ ' + file.name + ' chunk ' + (chunkIndex+1) + ' network error';
    row.className = 'msg fail';
    nextFile();
  };
  xhr.send(blob);
}

function finalise(file, id, row) {
  if (cancelled) return;
  row.textContent = file.name + ' — finalising...';
  setBar(99);
  currentID = null;

  var xhr = new XMLHttpRequest();
  currentXHR = xhr;
  xhr.open('POST','/upload/finalise?id=' + encodeURIComponent(id), true);

  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (cancelled) return;
    if (xhr.status === 200) {
      row.textContent = '✓ ' + file.name;
      row.className = 'msg done';
      setBar(100);
    } else {
      row.textContent = '✗ ' + file.name + ' finalise failed: ' + xhr.responseText;
      row.className = 'msg fail';
    }
    nextFile();
  };
  xhr.onerror = function() {
    if (cancelled) return;
    row.textContent = '✗ ' + file.name + ' finalise network error';
    row.className = 'msg fail';
    nextFile();
  };
  xhr.send();
}

// ---- File management actions ----

function deleteFile(name) {
  if (!confirm('Delete "' + name + '"?')) return;
  var xhr = new XMLHttpRequest();
  xhr.open('POST', '/upload/delete', true);
  xhr.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (xhr.status === 200) refreshList();
    else alert('Delete failed: ' + xhr.responseText);
  };
  xhr.send('name=' + encodeURIComponent(name));
}

function togglePublic(name, makePublic) {
  var xhr = new XMLHttpRequest();
  xhr.open('POST', '/upload/setpublic', true);
  xhr.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (xhr.status === 200) refreshList();
    else alert('Failed: ' + xhr.responseText);
  };
  xhr.send('name=' + encodeURIComponent(name) + '&public=' + (makePublic ? '1' : '0'));
}

function refreshList() {
  var xhr = new XMLHttpRequest();
  xhr.open('GET', '/upload/filelist', true);
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4 || xhr.status !== 200) return;
    document.getElementById('filelist').innerHTML = xhr.responseText;
  };
  xhr.send();
}

// ---------------- Public directory sync ----------------

function refreshPublicStatus() {
  var xhr = new XMLHttpRequest();
  xhr.open('GET', '/upload/publicsync/status', true);
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (xhr.status !== 200) return;

    var s = null;
    try { s = JSON.parse(xhr.responseText); } catch(e) { return; }

    pubActive  = !!s.active;
    pubRunning = !!(s.job && s.job.running);

    if (s.job && s.job.running) {
      showPubBar(true);
      var total = s.job.totalBytes || 0;
      var done  = s.job.doneBytes  || 0;
      var pct = total > 0 ? (done / total) * 100 : 0;
      setPubBar(pct);
      document.getElementById('pubbarname').textContent =
        (s.job.action === 'copy' ? 'copying' : 'removing') +
        ' — ' + (s.job.doneFiles || 0) + '/' + (s.job.totalFiles || 0) + ' files';
    } else {
      showPubBar(false);
      setPubBar(0);
      document.getElementById('pubbarname').textContent = '';
    }

    setPubBtn();

    if (s.job && !s.job.running && s.job.error) {
      addPubMsg('✗ ' + s.job.error, 'fail');
    }
  };
  xhr.send();
}

function startPublicPolling() {
  if (pubTimer) clearInterval(pubTimer);
  pubTimer = setInterval(function () {
    refreshPublicStatus();
  }, 600);
}

function stopPublicPolling() {
  if (pubTimer) clearInterval(pubTimer);
  pubTimer = null;
}

function togglePublicDir() {
  if (pubRunning) return;

  var action = pubActive ? 'moveback' : 'move';
  if (action === 'moveback') {
    if (!confirm('Move ALL files back from public directory?')) return;
  } else {
    document.getElementById('pubmsglist').innerHTML = '';
  }

  pubRunning = true;
  setPubBtn();
  showPubBar(true);
  setPubBar(0);
  document.getElementById('pubbarname').textContent = 'starting...';

  var xhr = new XMLHttpRequest();
  xhr.open('POST', '/upload/publicsync?action=' + encodeURIComponent(action), true);
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    if (xhr.status !== 200) {
      pubRunning = false;
      setPubBtn();
      addPubMsg('✗ request failed: ' + (xhr.responseText || xhr.status), 'fail');
      return;
    }
    startPublicPolling();
    setTimeout(function() { refreshPublicStatus(); }, 200);
    setTimeout(function() { refreshPublicStatus(); }, 800);
    setTimeout(function() { stopPublicPolling(); refreshList(); }, 20000);
  };
  xhr.send();
}

function downloadUrlsTxt() {
  var el = document.getElementById('urlstext');
  el.innerHTML = '<span class="spinner"></span> Loading...';
  var xhr = new XMLHttpRequest();
  xhr.open('GET', '/upload/generate-urls', true);
  xhr.responseType = 'blob';
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    el.textContent = 'urls.txt';
    if (xhr.status !== 200) {
      alert('Failed to generate urls.txt');
      return;
    }
    var blob = xhr.response;
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'urls.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(a.href);
  };
  xhr.onerror = function() {
    el.textContent = 'urls.txt';
    alert('Network error generating urls.txt');
  };
  xhr.send();
}

function downloadSha256Txt() {
  var el = document.getElementById('sha256text');
  el.innerHTML = '<span class="spinner"></span> Loading...';
  var xhr = new XMLHttpRequest();
  xhr.open('GET', '/upload/generate-sha256', true);
  xhr.responseType = 'blob';
  xhr.onreadystatechange = function() {
    if (xhr.readyState !== 4) return;
    el.textContent = 'sha256.txt';
    if (xhr.status !== 200) {
      alert('Failed to generate sha256.txt');
      return;
    }
    var blob = xhr.response;
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'sha256.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(a.href);
  };
  xhr.onerror = function() {
    el.textContent = 'sha256.txt';
    alert('Network error generating sha256.txt');
  };
  xhr.send();
}
</script>
</body>
</html>`

const downloadHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Download Files</title>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet">
<style>` + sapHorizonCSS + `
header{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;padding:0 16px;background:#1c2d3d;height:56px;border-bottom:1px solid rgba(255,255,255,0.1)}
header h1{color:#fff;font-size:18px;font-weight:700}
header button{border-radius:8px;border:1px solid rgba(255,255,255,0.2);background:transparent;color:#fff;padding:8px 14px;font-size:13px;font-family:"72",sans-serif;font-weight:700;cursor:pointer;transition:background 0.2s;display:flex;align-items:center;gap:6px}
header button:hover{background:rgba(255,255,255,0.1)}
main{max-width:640px;margin:0 auto;padding:20px 16px 24px}
.section{background:#fff;border:1px solid #c1c6d7;border-radius:8px;padding:16px;box-shadow:0 1px 4px rgba(0,0,0,0.04);margin-bottom:16px}
.item{padding:12px 0;border-bottom:1px solid #edeeef;font-size:14px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px}
.item:last-child{border-bottom:none;padding-bottom:0}
.item:first-child{padding-top:0}
.item-info{flex:1;min-width:0;margin-right:8px}
.item-name{font-weight:700;color:#191c1d;word-break:break-all;margin-bottom:4px}
.item-meta{font-size:12px;color:#727786;display:flex;align-items:center;gap:6px}
.pub-badge{color:#0058c2;font-size:11px;font-weight:700;background:#e7f0ff;padding:2px 6px;border-radius:4px}
a.dl{display:inline-flex;align-items:center;gap:6px;background:#0058c2;color:#fff;padding:8px 16px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:700;transition:background 0.2s,transform 0.1s}
a.dl:hover{background:#004396}
a.dl:active{transform:scale(0.98)}
.empty{color:#727786;font-size:14px;padding:12px 0;text-align:center}
.material-symbols-outlined{font-variation-settings:'FILL' 0,'wght' 400,'GRAD' 0,'opsz' 24}
</style>
</head>
<body>
<header>
  <h1>File Downloader</h1>
  <form method="POST" action="/logout" style="display:inline">
    <button type="submit"><span class="material-symbols-outlined" style="font-size:18px">logout</span> Logout</button>
  </form>
</header>
<main>
  <div class="section">
    {{range .Files}}
    <div class="item">
      <div class="item-info">
        <div class="item-name">{{.Name}}</div>
        <div class="item-meta">
          <span class="material-symbols-outlined" style="font-size:14px">insert_drive_file</span>
          {{humanSize .Size}}
          {{if .Public}}<span class="pub-badge">Public</span>{{end}}
        </div>
      </div>
      <a class="dl" href="/download/file?name={{urlquery .Name}}"><span class="material-symbols-outlined" style="font-size:16px">download</span> Download</a>
    </div>
    {{else}}
    <div class="empty">No files available</div>
    {{end}}
  </div>
</main>
</body>
</html>`

const publicHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Public Files</title>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet">
<style>` + sapHorizonCSS + `
header{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;padding:0 16px;background:#1c2d3d;height:56px;border-bottom:1px solid rgba(255,255,255,0.1)}
header h1{color:#fff;font-size:18px;font-weight:700}
header a{border-radius:8px;border:1px solid rgba(255,255,255,0.2);background:transparent;color:#fff;padding:8px 14px;font-size:13px;font-family:"72",sans-serif;font-weight:700;cursor:pointer;transition:background 0.2s;display:flex;align-items:center;gap:6px;text-decoration:none}
header a:hover{background:rgba(255,255,255,0.1)}
main{max-width:640px;margin:0 auto;padding:20px 16px 24px}
.section{background:#fff;border:1px solid #c1c6d7;border-radius:8px;padding:16px;box-shadow:0 1px 4px rgba(0,0,0,0.04);margin-bottom:16px}
.item{padding:12px 0;border-bottom:1px solid #edeeef;font-size:14px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px}
.item:last-child{border-bottom:none;padding-bottom:0}
.item:first-child{padding-top:0}
.item-info{flex:1;min-width:0;margin-right:8px}
.item-name{font-weight:700;color:#191c1d;word-break:break-all;margin-bottom:4px}
.item-meta{font-size:12px;color:#727786;display:flex;align-items:center;gap:6px}
a.dl{display:inline-flex;align-items:center;gap:6px;background:#0058c2;color:#fff;padding:8px 16px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:700;transition:background 0.2s,transform 0.1s}
a.dl:hover{background:#004396}
a.dl:active{transform:scale(0.98)}
.empty{color:#727786;font-size:14px;padding:12px 0;text-align:center}
.material-symbols-outlined{font-variation-settings:'FILL' 0,'wght' 400,'GRAD' 0,'opsz' 24}
</style>
</head>
<body>
<header>
  <h1>Public Files</h1>
  <a href="/download/login"><span class="material-symbols-outlined" style="font-size:18px">login</span> Login for all</a>
</header>
<main>
  <div class="section">
    {{range .Files}}
    <div class="item">
      <div class="item-info">
        <div class="item-name">{{.Name}}</div>
        <div class="item-meta">
          <span class="material-symbols-outlined" style="font-size:14px">insert_drive_file</span>
          {{humanSize .Size}}
        </div>
      </div>
      <a class="dl" href="/public/file?name={{urlquery .Name}}"><span class="material-symbols-outlined" style="font-size:16px">download</span> Download</a>
    </div>
    {{else}}
    <div class="empty">No public files available</div>
    {{end}}
  </div>
</main>
</body>
</html>`

// -------------------------------------------------------
// File list HTML snippet (shared between page + XHR refresh)
// -------------------------------------------------------

func fileListHTML(host string) string {
	files := listFiles()
	if len(files) == 0 {
		return `<div style="color:#727786;font-size:14px;padding:12px 0;text-align:center">No uploaded files</div>`
	}
	var sb strings.Builder
	for _, f := range files {
		pubLink := ""
		pubBtn := ""
		if f.Public {
			link := "https://" + host + "/public/file?name=" + url.QueryEscape(f.Name)
			pubLink = `<div class="pub-link"><span class="material-symbols-outlined" style="font-size:12px;vertical-align:text-bottom">link</span> <a href="` +
				template.HTMLEscapeString(link) + `" target="_blank">` +
				template.HTMLEscapeString(link) + `</a></div>`
			pubBtn = `<button class="btn-pub" onclick="togglePublic(` +
				`'` + template.JSEscapeString(f.Name) + `',false)` +
				`" title="Make Private"><span class="material-symbols-outlined" style="font-size:18px;color:#0058c2">visibility_off</span></button>`
		} else {
			pubBtn = `<button class="btn-pub" onclick="togglePublic(` +
				`'` + template.JSEscapeString(f.Name) + `',true)` +
				`" title="Make Public"><span class="material-symbols-outlined" style="font-size:18px">visibility</span></button>`
		}

		pubBadge := ""
		if f.Public {
			pubBadge = ` <span class="pub-badge">Public</span>`
		}

		sum, err := getFileSHA256Cached(f.Name)
		hashLine := ""
		if err != nil {
			hashLine = "SHA256: (error)"
		} else {
			hashLine = "SHA256: " + sum
		}

		sb.WriteString(`<div class="item">`)
		sb.WriteString(`<div class="item-top">`)
		sb.WriteString(`<span class="item-name">`)
		sb.WriteString(template.HTMLEscapeString(f.Name))
		sb.WriteString(pubBadge)
		sb.WriteString(`</span>`)
		sb.WriteString(`<span class="item-btns">`)
		sb.WriteString(pubBtn)
		sb.WriteString(` <button class="btn-delete" onclick="deleteFile('`)
		sb.WriteString(template.JSEscapeString(f.Name))
		sb.WriteString(`')" title="Delete"><span class="material-symbols-outlined" style="font-size:18px">delete</span></button>`)
		sb.WriteString(`</span>`)
		sb.WriteString(`</div>`)

		sb.WriteString(`<div class="item-meta">`)
		sb.WriteString(`<span class="material-symbols-outlined" style="font-size:14px;margin-right:2px">insert_drive_file</span>`)
		sb.WriteString(humanSize(f.Size))
		sb.WriteString(`<div style="color:#727786;font-size:11px;word-break:break-all;margin-top:4px">`)
		sb.WriteString(template.HTMLEscapeString(hashLine))
		sb.WriteString(`</div>`)
		sb.WriteString(`</div>`)

		sb.WriteString(pubLink)
		sb.WriteString(`</div>`)
	}
	return sb.String()
}

// -------------------------------------------------------
// Upload handlers
// -------------------------------------------------------

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	_, ok := getSession(r)
	if ok {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	renderTemplate(w, loginHTML, map[string]interface{}{
		"Error": "",
	})
}

func handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	user := strings.TrimSpace(r.FormValue("username"))
	pass := r.FormValue("password")

	var role string
	if secureCompare(user, uploadUser) && secureCompare(pass, uploadPass) {
		role = "upload"
	} else if secureCompare(user, downloadUser) && secureCompare(pass, downloadPass) {
		role = "download"
	}

	if role != "" {
		token := createSession(role)
		setSessionCookie(w, token)
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	time.Sleep(500 * time.Millisecond)
	renderTemplate(w, loginHTML, map[string]interface{}{
		"Error": "invalid credentials",
	})
}

func handleUploadPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	host := r.Host
	renderTemplate(w, uploadHTML, map[string]interface{}{
		"FileListHTML":  template.HTML(fileListHTML(host)),
		"PublicBaseURL": requestBaseURL(r),
		"Storage":       getStorageView(),
	})
}

func handleUploadFileList(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		http.Error(w, "unauthorized", 401)
		return
	}
	host := r.Host
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, fileListHTML(host))
}

func handleUploadStart(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}
	if err := r.ParseForm(); err != nil {
		jsonErr(w, "bad request", 400)
		return
	}
	filename := filepath.Base(r.FormValue("filename"))
	if filename == "" || filename == "." {
		jsonErr(w, "bad filename", 400)
		return
	}
	totalSize, _ := strconv.ParseInt(r.FormValue("size"), 10, 64)
	totalChunks, _ := strconv.ParseInt(r.FormValue("totalchunks"), 10, 64)
	if totalChunks < 1 {
		totalChunks = 1
	}

	id := fmt.Sprintf("%d", time.Now().UnixNano())
	tmpPath := filepath.Join(uploadDir, ".tmp-"+id)

	f, err := os.Create(tmpPath)
	if err != nil {
		jsonErr(w, "cannot create temp file", 500)
		return
	}
	_ = f.Close()

	uploadsMu.Lock()
	uploads[id] = &UploadState{
		Filename:    filename,
		TotalSize:   totalSize,
		TotalChunks: totalChunks,
		FilePath:    tmpPath,
	}
	uploadsMu.Unlock()

	log.Printf("Upload started: id=%s file=%s chunks=%d size=%s",
		id, filename, totalChunks, humanSize(totalSize))

	jsonOK(w, map[string]string{"id": id})
}

func handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}

	id := r.URL.Query().Get("id")
	indexStr := r.URL.Query().Get("index")
	totalStr := r.URL.Query().Get("total")

	chunkIndex, err := strconv.ParseInt(indexStr, 10, 64)
	if err != nil {
		jsonErr(w, "bad index", 400)
		return
	}
	totalChunks, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil {
		jsonErr(w, "bad total", 400)
		return
	}

	uploadsMu.RLock()
	state, exists := uploads[id]
	uploadsMu.RUnlock()

	if !exists {
		jsonErr(w, "unknown upload id", 400)
		return
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	if state.Cancelled {
		jsonErr(w, "upload cancelled", 400)
		return
	}

	f, err := os.OpenFile(state.FilePath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		jsonErr(w, "cannot open temp file", 500)
		return
	}

	written, err := io.Copy(f, r.Body)
	_ = f.Close()

	if err != nil {
		jsonErr(w, "write error: "+err.Error(), 500)
		return
	}

	state.Received += written
	state.ChunksDone++

	log.Printf("Chunk %d/%d for %s: %s (total: %s)",
		chunkIndex+1, totalChunks,
		state.Filename,
		humanSize(written),
		humanSize(state.Received),
	)

	jsonOK(w, map[string]interface{}{
		"ok":         true,
		"chunk":      chunkIndex,
		"received":   state.Received,
		"chunksDone": state.ChunksDone,
	})
}

func handleUploadFinalise(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}

	id := r.URL.Query().Get("id")

	uploadsMu.RLock()
	state, exists := uploads[id]
	uploadsMu.RUnlock()

	if !exists {
		jsonErr(w, "unknown upload id", 400)
		return
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	if state.Cancelled {
		jsonErr(w, "upload was cancelled", 400)
		return
	}

	finalPath := filepath.Join(uploadDir, state.Filename)
	_ = os.Remove(finalPath)

	if err := os.Rename(state.FilePath, finalPath); err != nil {
		if err2 := copyFile(state.FilePath, finalPath); err2 != nil {
			log.Println("finalise:", err, err2)
			jsonErr(w, "finalise error: "+err2.Error(), 500)
			return
		}
		_ = os.Remove(state.FilePath)
	}

	dropHashCache(state.Filename)
	_, _ = getFileSHA256Cached(state.Filename)

	state.Done = true

	uploadsMu.Lock()
	delete(uploads, id)
	uploadsMu.Unlock()

	log.Printf("Finalised: %s (%s)", state.Filename, humanSize(state.Received))

	jsonOK(w, map[string]interface{}{
		"ok":       true,
		"filename": state.Filename,
		"size":     state.Received,
	})
}

func handleUploadCancel(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}

	id := r.URL.Query().Get("id")

	uploadsMu.Lock()
	state, exists := uploads[id]
	if exists {
		state.Cancelled = true
		delete(uploads, id)
	}
	uploadsMu.Unlock()

	if exists && state.FilePath != "" {
		_ = os.Remove(state.FilePath)
		log.Printf("Upload cancelled: %s (temp removed)", state.Filename)
	}

	jsonOK(w, map[string]bool{"ok": true})
}

func handleUploadDelete(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}
	if err := r.ParseForm(); err != nil {
		jsonErr(w, "bad request", 400)
		return
	}

	name := safeName(r.FormValue("name"))
	if name == "" {
		jsonErr(w, "bad filename", 400)
		return
	}

	fpath, ok := safeFilePath(name)
	if !ok {
		jsonErr(w, "forbidden", 403)
		return
	}

	if err := os.Remove(fpath); err != nil {
		if os.IsNotExist(err) {
			jsonErr(w, "file not found", 404)
			return
		}
		jsonErr(w, "delete error: "+err.Error(), 500)
		return
	}

	setPublic(name, false)
	savePublicList()
	dropHashCache(name)

	log.Printf("Deleted: %s", name)
	jsonOK(w, map[string]bool{"ok": true})
}

func handleSetPublic(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}
	if err := r.ParseForm(); err != nil {
		jsonErr(w, "bad request", 400)
		return
	}

	name := safeName(r.FormValue("name"))
	if name == "" {
		jsonErr(w, "bad filename", 400)
		return
	}

	fpath, ok := safeFilePath(name)
	if !ok {
		jsonErr(w, "forbidden", 403)
		return
	}
	if _, err := os.Stat(fpath); os.IsNotExist(err) {
		jsonErr(w, "file not found", 404)
		return
	}

	pub := r.FormValue("public") == "1"
	setPublic(name, pub)
	savePublicList()

	log.Printf("Set public=%v: %s", pub, name)
	jsonOK(w, map[string]bool{"ok": true, "public": pub})
}

// -------------------------------------------------------
// Public directory sync handlers
// -------------------------------------------------------

func publicDirActive() bool {
	entries, err := os.ReadDir(publicDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		if n == "urls.txt" {
			continue
		}
		return true
	}
	return false
}

func snapshotPublicJob() *PublicSyncJob {
	publicJobMu.Lock()
	defer publicJobMu.Unlock()
	if publicJob == nil {
		return nil
	}
	// shallow copy for safe reads
	j := *publicJob
	j.DoneBytes = atomic.LoadInt64(&publicJob.DoneBytes)
	j.DoneFiles = atomic.LoadInt64(&publicJob.DoneFiles)
	return &j
}




func startPublicMoveJob() (*PublicSyncJob, error) {
	// Determine files to move (from uploads/)
	entries, err := os.ReadDir(uploadDir)
	if err != nil {
		return nil, err
	}
	type item struct {
		name string
		size int64
	}
	var items []item
	var totalBytes int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{name: n, size: info.Size()})
		totalBytes += info.Size()
	}

	publicJobMu.Lock()
	if publicJob != nil && publicJob.Running {
		publicJobMu.Unlock()
		return nil, fmt.Errorf("a public sync job is already running")
	}
	j := &PublicSyncJob{
		ID:         fmt.Sprintf("%d", time.Now().UnixNano()),
		Action:     "move",
		Running:    true,
		TotalFiles: int64(len(items)),
		TotalBytes: totalBytes,
		Started:    time.Now(),
	}
	publicJob = j
	publicJobMu.Unlock()

	go func() {
		defer func() {
			publicJobMu.Lock()
			j.Running = false
			j.Finished = time.Now()
			publicJobMu.Unlock()
		}()

		_ = os.MkdirAll(publicDir, 0755)

		for _, it := range items {
			src, ok := safeFilePath(it.name)
			if !ok {
				continue
			}
			dst, ok := safePublicPath(it.name)
			if !ok {
				continue
			}

			// Try rename first (fast, same filesystem)
			if err := os.Rename(src, dst); err != nil {
				// Fallback: copy + delete source
				if err2 := copyFile(src, dst); err2 != nil {
					publicJobMu.Lock()
					j.Error = "move error: " + err2.Error()
					publicJobMu.Unlock()
					return
				}
				_ = os.Remove(src)
			}

			dropHashCache(it.name)
			atomic.AddInt64(&j.DoneBytes, it.size)
			atomic.AddInt64(&j.DoneFiles, 1)
		}
	}()

	return j, nil
}

func startPublicMoveBackJob() (*PublicSyncJob, error) {
	publicJobMu.Lock()
	if publicJob != nil && publicJob.Running {
		publicJobMu.Unlock()
		return nil, fmt.Errorf("a public sync job is already running")
	}
	j := &PublicSyncJob{
		ID:      fmt.Sprintf("%d", time.Now().UnixNano()),
		Action:  "moveback",
		Running: true,
		Started: time.Now(),
	}
	publicJob = j
	publicJobMu.Unlock()

	go func() {
		defer func() {
			publicJobMu.Lock()
			j.Running = false
			j.Finished = time.Now()
			publicJobMu.Unlock()
		}()

		entries, err := os.ReadDir(publicDir)
		if err != nil {
			if os.IsNotExist(err) {
				return
			}
			publicJobMu.Lock()
			j.Error = "moveback read dir: " + err.Error()
			publicJobMu.Unlock()
			return
		}

		var totalFiles int64
		var totalBytes int64
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasPrefix(n, ".") || n == "urls.txt" {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			totalFiles++
			totalBytes += info.Size()
		}
		publicJobMu.Lock()
		j.TotalFiles = totalFiles
		j.TotalBytes = totalBytes
		publicJobMu.Unlock()

		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasPrefix(n, ".") {
				continue
			}
			// Remove urls.txt but don't move it back
			if n == "urls.txt" {
				p, ok := safePublicPath(n)
				if ok {
					_ = os.Remove(p)
				}
				continue
			}

			src, ok := safePublicPath(n)
			if !ok {
				continue
			}
			dst, ok := safeFilePath(n)
			if !ok {
				continue
			}

			sz := int64(0)
			if info, err := e.Info(); err == nil {
				sz = info.Size()
			}

			// Try rename first (fast, same filesystem)
			if err := os.Rename(src, dst); err != nil {
				if err2 := copyFile(src, dst); err2 != nil {
					publicJobMu.Lock()
					j.Error = "moveback error: " + err2.Error()
					publicJobMu.Unlock()
					return
				}
				_ = os.Remove(src)
			}

			atomic.AddInt64(&j.DoneBytes, sz)
			atomic.AddInt64(&j.DoneFiles, 1)
		}
	}()

	return j, nil
}

func handlePublicSyncStart(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}
	action := r.URL.Query().Get("action")
	switch action {
	case "move":
		j, err := startPublicMoveJob()
		if err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		jsonOK(w, map[string]interface{}{"ok": true, "job": j})
	case "moveback":
		j, err := startPublicMoveBackJob()
		if err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		jsonOK(w, map[string]interface{}{"ok": true, "job": j})
	default:
		jsonErr(w, "bad action", 400)
	}
}

func handleGenerateURLs(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		http.Error(w, "unauthorized", 401)
		return
	}

	entries, err := os.ReadDir(publicDir)
	if err != nil {
		http.Error(w, "cannot read public directory", 500)
		return
	}

	base := requestBaseURL(r)
	var sb strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") || n == "urls.txt" {
			continue
		}
		sb.WriteString(base)
		sb.WriteString("/pub/")
		sb.WriteString(url.PathEscape(n))
		sb.WriteByte('\n')
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="urls.txt"`)
	fmt.Fprint(w, sb.String())
}

func handleGenerateSHA256(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		http.Error(w, "unauthorized", 401)
		return
	}

	entries, err := os.ReadDir(publicDir)
	if err != nil {
		http.Error(w, "cannot read public directory", 500)
		return
	}

	var sb strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") || n == "urls.txt" {
			continue
		}

		fpath := filepath.Join(publicDir, n)
		sum, err := sha256OfFile(fpath)
		if err != nil {
			sb.WriteString(n)
			sb.WriteString("  (hash error: ")
			sb.WriteString(err.Error())
			sb.WriteString(")\n")
			continue
		}
		sb.WriteString(sum)
		sb.WriteString("  ")
		sb.WriteString(n)
		sb.WriteByte('\n')
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sha256.txt"`)
	fmt.Fprint(w, sb.String())
}

func handlePublicSyncStatus(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "upload") {
		jsonErr(w, "unauthorized", 401)
		return
	}
	j := snapshotPublicJob()
	jsonOK(w, map[string]interface{}{
		"ok":     true,
		"active": publicDirActive(),
		"job":    j,
	})
}

// -------------------------------------------------------
// Download handlers
// -------------------------------------------------------


func handleDownloadPage(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "download") {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	renderTemplate(w, downloadHTML, map[string]interface{}{"Files": listFiles()})
}

func handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	if !requireRole(r, "download") {
		http.Error(w, "unauthorized", 401)
		return
	}
	serveFileFromDir(w, r, uploadDir, r.URL.Query().Get("name"))
}

// -------------------------------------------------------
// Public handlers (no login required) - per-file public toggles
// -------------------------------------------------------

func handlePublicPage(w http.ResponseWriter, r *http.Request) {
	all := listFiles()
	var pub []FileInfo
	for _, f := range all {
		if f.Public {
			pub = append(pub, f)
		}
	}
	renderTemplate(w, publicHTML, map[string]interface{}{"Files": pub})
}

func handlePublicFile(w http.ResponseWriter, r *http.Request) {
	name := safeName(r.URL.Query().Get("name"))
	if name == "" {
		http.Error(w, "bad filename", 400)
		return
	}
	if !isPublic(name) {
		http.Error(w, "file is not public", 403)
		return
	}
	serveFileFromDir(w, r, uploadDir, name)
}

// -------------------------------------------------------
// Public directory file serving (no login): /pub/<filename> and /pub/urls.txt
// -------------------------------------------------------

func handlePubDir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", 405)
		return
	}

	// Use EscapedPath so we can unescape properly (spaces etc).
	escaped := r.URL.EscapedPath() // e.g. /pub/my%20file.bin
	if !strings.HasPrefix(escaped, "/pub/") {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(escaped, "/pub/")
	// Disallow directory listing
	if rest == "" || strings.HasSuffix(rest, "/") {
		http.NotFound(w, r)
		return
	}

	name, err := url.PathUnescape(rest)
	if err != nil {
		http.Error(w, "bad path", 400)
		return
	}
	name = path.Base(name) // just in case
	name = safeName(name)
	if name == "" {
		http.Error(w, "bad filename", 400)
		return
	}

	serveFileFromDir(w, r, publicDir, name)
}

// -------------------------------------------------------
// Shared file serving logic
// -------------------------------------------------------

func serveFileFromDir(w http.ResponseWriter, r *http.Request, dir, name string) {
	var fpath string
	var ok bool
	if dir == uploadDir {
		fpath, ok = safeFilePath(name)
	} else {
		fpath, ok = safePathInDir(dir, name)
	}
	if !ok {
		http.Error(w, "bad filename", 400)
		return
	}

	f, err := os.Open(fpath)
	if err != nil {
		http.Error(w, "file not found", 404)
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		http.Error(w, "stat error", 500)
		return
	}

	w.Header().Set("Content-Disposition", contentDispositionAttachment(name))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	http.ServeContent(w, r, name, stat.ModTime(), f)
}

// -------------------------------------------------------
// Logout / Root
// -------------------------------------------------------

func handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil {
		sessionsMu.Lock()
		delete(sessions, cookie.Value)
		sessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:   "session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

func handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s, ok := getSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>File Manager</title>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet">
<style>` + sapHorizonCSS + sapLoginCSS + `
.btn-outline { margin-bottom:12px; display:flex; align-items:center; justify-content:center; gap:8px; }
.btn-outline:last-of-type { margin-bottom:0; }
</style>
</head>
<body>
<div class="card">
  <h1>File Server</h1>
  {{if .ShowUpload}}<a href="/upload" class="btn-outline"><span class="material-symbols-outlined" style="font-size:18px">cloud_upload</span> Upload Files</a>{{end}}
  {{if .ShowDownload}}<a href="/download" class="btn-outline"><span class="material-symbols-outlined" style="font-size:18px">cloud_download</span> Download Files</a>{{end}}
  <a href="/public" class="btn-outline"><span class="material-symbols-outlined" style="font-size:18px">public</span> Public Files</a>
  <form method="POST" action="/logout" style="margin-top:12px">
    <button type="submit" class="btn-primary" style="background:#555;width:100%;display:flex;align-items:center;justify-content:center;gap:6px"><span class="material-symbols-outlined" style="font-size:18px">logout</span> Logout</button>
  </form>
</div>
<div class="footer">&copy; 2026 Symbiosis Systems</div>
</body>
</html>`
	renderTemplate(w, html, map[string]interface{}{
		"ShowUpload":   s.Role == "upload",
		"ShowDownload": s.Role == "download",
	})
}

// -------------------------------------------------------
// Cleanup helpers
// -------------------------------------------------------

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func cleanupSessions() {
	for {
		time.Sleep(30 * time.Minute)
		now := time.Now()
		sessionsMu.Lock()
		for k, v := range sessions {
			if now.After(v.Expires) {
				delete(sessions, k)
			}
		}
		sessionsMu.Unlock()
	}
}

func cleanupStaleUploads() {
	for {
		time.Sleep(2 * time.Hour)
		entries, err := os.ReadDir(uploadDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".tmp-") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if time.Since(info.ModTime()) > 3*time.Hour {
				p := filepath.Join(uploadDir, e.Name())
				log.Println("Removing stale temp:", p)
				_ = os.Remove(p)
			}
		}
	}
}

// -------------------------------------------------------
// Main
// -------------------------------------------------------

func main() {
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		log.Fatal("cannot create uploads dir:", err)
	}
	if err := os.MkdirAll(publicDir, 0755); err != nil {
		log.Fatal("cannot create public dir:", err)
	}

	loadPublicList()

	go cleanupSessions()
	go cleanupStaleUploads()

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleRoot)

	// Upload
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			handleLoginPage(w, r)
		case http.MethodPost:
			handleLoginPost(w, r)
		default:
			http.Error(w, "method not allowed", 405)
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadPage(w, r)
	})
	mux.HandleFunc("/upload/filelist", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadFileList(w, r)
	})
	mux.HandleFunc("/upload/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadStart(w, r)
	})
	mux.HandleFunc("/upload/chunk", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadChunk(w, r)
	})
	mux.HandleFunc("/upload/finalise", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadFinalise(w, r)
	})
	mux.HandleFunc("/upload/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadCancel(w, r)
	})
	mux.HandleFunc("/upload/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleUploadDelete(w, r)
	})
	mux.HandleFunc("/upload/setpublic", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleSetPublic(w, r)
	})

	// Public directory sync (upload-only)
	mux.HandleFunc("/upload/publicsync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		handlePublicSyncStart(w, r)
	})
	mux.HandleFunc("/upload/publicsync/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handlePublicSyncStatus(w, r)
	})
	mux.HandleFunc("/upload/generate-urls", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleGenerateURLs(w, r)
	})
	mux.HandleFunc("/upload/generate-sha256", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleGenerateSHA256(w, r)
	})

	// Download (requires login)

	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleDownloadPage(w, r)
	})
	mux.HandleFunc("/download/file", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handleDownloadFile(w, r)
	})

	// Public (no login) - per-file public toggle system
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handlePublicPage(w, r)
	})
	mux.HandleFunc("/public/file", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		handlePublicFile(w, r)
	})

	// Public directory direct downloads (no login): /pub/<filename> and /pub/urls.txt
	mux.HandleFunc("/pub/", handlePubDir)

	mux.HandleFunc("/logout", handleLogout)

	srv := &http.Server{
		Addr:           listenPort,
		Handler:        mux,
		ReadTimeout:    0,
		WriteTimeout:   0,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Printf("Listening on %s", listenPort)
	log.Printf("Upload user  : %q", uploadUser)
	log.Printf("Download user: %q", downloadUser)

	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
