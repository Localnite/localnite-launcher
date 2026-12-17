package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

const (
	clientExe      = "FortniteClient-Win64-Shipping.exe"
	injectorZipURL = "https://nightly.link/jokelbaf/proton-injector/workflows/build/master/proton-injector.zip"
	injectorExe    = "injector64.exe"
	geRepo         = "GloriousEggroll/proton-ge-custom"
	lateExe        = "lateinject.exe"
)

// Built from ./lateinject (GOOS=windows); loads a DLL into a running process.
//
//go:embed lateinject.exe
var lateInjectBin []byte

// Same login markers Reboot Launcher waits for before loading its server DLL.
var loggedInLines = []string{"[UOnlineAccountCommon::ContinueLoggingIn]", "(Completed)"}

// ---------- paths / logging ----------

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return os.Getenv("HOME")
}

func dataDir() string {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		base = filepath.Join(homeDir(), ".local", "share")
	}
	return filepath.Join(base, "localnite")
}

func logf(format string, a ...any) {
	os.MkdirAll(dataDir(), 0o755)
	f, err := os.OpenFile(filepath.Join(dataDir(), "launcher.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func fail(code int, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintln(os.Stderr, msg)
	logf("ERROR: %s", msg)
	exit(code)
}

// ---------- on exit ----------

// Wine creates Windows processes through wineserver, so they are not children of
// proton in the Linux process tree. Every process we start carries this marker
// on its command line instead, and onExit finds them by it.
var instanceTag = func() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "-lnid=" + hex.EncodeToString(b)
}()

// pidsWithCmdline returns every process whose command line contains all of subs.
func pidsWithCmdline(subs ...string) []int {
	var out []int
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cl := cmdline(pid)
		ok := cl != ""
		for _, s := range subs {
			ok = ok && strings.Contains(cl, s)
		}
		if ok {
			out = append(out, pid)
		}
	}
	return out
}

var (
	spawnedMu   sync.Mutex
	spawnedPids []int
	exitOnce    sync.Once
)

func init() {
	// Pdeathsig fires when the parent *thread* dies, so pin main to its thread.
	runtime.LockOSThread()
}

// startTracked starts cmd in its own process group and remembers it so onExit
// can kill it and everything it spawned. With tied, the kernel also SIGKILLs it
// if this process dies without running onExit (e.g. kill -9).
func startTracked(cmd *exec.Cmd, tied bool) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if tied {
		cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	spawnedMu.Lock()
	spawnedPids = append(spawnedPids, cmd.Process.Pid)
	spawnedMu.Unlock()
	return nil
}

// onExit kills every process this launcher created, children first. The wine
// server is left alone: other launcher instances may share the prefix.
func onExit() {
	exitOnce.Do(func() {
		spawnedMu.Lock()
		roots := append([]int(nil), spawnedPids...)
		spawnedMu.Unlock()

		var victims []int
		for _, r := range roots {
			victims = append(victims, processTree(r)...)
		}
		victims = append(victims, pidsWithCmdline(instanceTag)...)
		for _, r := range roots {
			syscall.Kill(-r, syscall.SIGKILL) // whole process group
		}
		for _, pid := range victims {
			syscall.Kill(pid, syscall.SIGKILL)
		}
		if len(victims) > 0 {
			logf("on_exit: killed %v", victims)
		}
	})
}

func exit(code int) {
	onExit()
	os.Exit(code)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func findClient(build string) string {
	for _, c := range []string{
		filepath.Join(build, "FortniteGame", "Binaries", "Win64", clientExe),
		filepath.Join(build, clientExe),
	} {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

// injector wants Windows paths; Z: maps to /.
func toWinePath(p string) string {
	abs, _ := filepath.Abs(p)
	return "Z:" + strings.ReplaceAll(abs, "/", `\`)
}

// Reboot Launcher removes this NVIDIA crash-reporting DLL from the build before
// every launch (it can crash the game on startup), so do the same.
const aftermathDLL = "GFSDK_Aftermath_Lib.dll"

func deleteAftermath(build string) {
	n := 0
	filepath.WalkDir(build, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(d.Name(), aftermathDLL) {
			return nil
		}
		if err := os.Remove(p); err != nil {
			logf("cannot delete %s: %v", p, err)
		} else {
			logf("deleted %s", p)
			n++
		}
		return nil
	})
	logf("%s: %d deleted", aftermathDLL, n)
}

// ---------- headless patch ----------

// Reboot Launcher's patchHeadless: the shipping exe carries its default command
// line as a UTF-16 string. Swapping it for these flags makes every start of the
// exe headless, whatever arguments are passed. Both strings must stay the same
// length so nothing else in the binary moves.
var (
	headlessOriginal = utf16LE("-invitesession -invitefrom -party_joininfo_token -replay")
	headlessPatched  = utf16LE("-log -nosplash -nosound -nullrhi -useolditemcards" + strings.Repeat(" ", 7))
)

func init() {
	if len(headlessOriginal) != len(headlessPatched) {
		panic("headless patch strings differ in length")
	}
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

// writeFileAtomic writes to a temp file next to path, flushes it, then renames
// it into place, so a failure never leaves a half-written file behind.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// patchHeadless patches the first occurrence of the original string in exePath.
// It reports patched=false with no error when the exe is already patched, and an
// error (leaving the file untouched) when neither string is present. The first
// patch saves the untouched exe as exePath+".bak", which is never overwritten.
func patchHeadless(exePath string) (patched bool, err error) {
	data, err := os.ReadFile(exePath)
	if err != nil {
		return false, fmt.Errorf("cannot read %s: %w", exePath, err)
	}
	idx := bytes.Index(data, headlessOriginal)
	if idx < 0 {
		if bytes.Contains(data, headlessPatched) {
			return false, nil
		}
		return false, fmt.Errorf("%s: neither the original nor the patched string was found (unknown build)", filepath.Base(exePath))
	}
	if bytes.Contains(data[idx+len(headlessOriginal):], headlessOriginal) {
		logf("warning: more than one occurrence of the headless string in %s, patching the first", exePath)
	}
	st, err := os.Stat(exePath)
	if err != nil {
		return false, err
	}
	bak := exePath + ".bak"
	if _, err := os.Stat(bak); os.IsNotExist(err) {
		if err := writeFileAtomic(bak, data, st.Mode().Perm()); err != nil {
			return false, fmt.Errorf("cannot write backup %s: %w", bak, err)
		}
	}
	copy(data[idx:], headlessPatched)
	if err := writeFileAtomic(exePath, data, st.Mode().Perm()); err != nil {
		return false, fmt.Errorf("cannot write %s (read-only drive?): %w", exePath, err)
	}
	return true, nil
}

// unpatchHeadless restores the exe from the backup patchHeadless made.
func unpatchHeadless(exePath string) error {
	bak := exePath + ".bak"
	data, err := os.ReadFile(bak)
	if err != nil {
		return fmt.Errorf("no backup to restore: %w", err)
	}
	st, err := os.Stat(exePath)
	perm := os.FileMode(0o644)
	if err == nil {
		perm = st.Mode().Perm()
	}
	if err := writeFileAtomic(exePath, data, perm); err != nil {
		return fmt.Errorf("cannot restore %s: %w", exePath, err)
	}
	return nil
}

// ---------- downloads ----------

type ghRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func httpGet(url string) (*http.Response, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "localnite-launcher")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: http %d", url, resp.StatusCode)
	}
	return resp, nil
}

func latestRelease(repo, tag string) (*ghRelease, error) {
	api := "https://api.github.com/repos/" + repo + "/releases/latest"
	if tag != "" {
		api = "https://api.github.com/repos/" + repo + "/releases/tags/" + tag
	}
	logf("querying %s", api)
	resp, err := httpGet(api)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func downloadTo(url, dest string) error {
	r, err := httpGet(url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, r.Body)
	return err
}

// ---------- injector ----------

// Returns the path to injector64.exe: explicit path, cached copy, or download.
func ensureInjector(requested string) (string, error) {
	if requested != "" {
		abs, _ := filepath.Abs(requested)
		if !fileExists(abs) {
			return "", fmt.Errorf("injector not found: %s", abs)
		}
		return abs, nil
	}
	dst := filepath.Join(dataDir(), injectorExe)
	if fileExists(dst) {
		return dst, nil
	}

	os.MkdirAll(dataDir(), 0o755)
	fmt.Println("Downloading proton-injector (first run only)...")
	tmp := filepath.Join(dataDir(), "injector-dl.zip")
	if err := downloadTo(injectorZipURL, tmp); err != nil {
		return "", err
	}
	defer os.Remove(tmp)

	zr, err := zip.OpenReader(tmp)
	if err != nil {
		return "", err
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if !strings.EqualFold(filepath.Base(zf.Name), injectorExe) {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return "", err
		}
		defer rc.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return "", err
		}
		defer out.Close()
		if _, err := io.Copy(out, rc); err != nil {
			os.Remove(dst)
			return "", err
		}
		return dst, nil
	}
	return "", fmt.Errorf("%s not found inside the downloaded zip", injectorExe)
}

// ---------- Proton GE ----------

// Returns the path to the `proton` script, downloading GE-Proton if needed.
func ensureProton(tag string) (string, string, error) {
	root := filepath.Join(dataDir(), "proton")

	if tag != "" {
		if p := filepath.Join(root, tag, "proton"); fileExists(p) {
			return p, tag, nil
		}
	}

	rel, err := latestRelease(geRepo, tag)
	if err != nil {
		// offline fallback: any installed build
		if entries, e := os.ReadDir(root); e == nil {
			for i := len(entries) - 1; i >= 0; i-- {
				p := filepath.Join(root, entries[i].Name(), "proton")
				if fileExists(p) {
					logf("offline, using installed %s", entries[i].Name())
					return p, entries[i].Name(), nil
				}
			}
		}
		return "", "", err
	}

	dest := filepath.Join(root, rel.TagName)
	if p := filepath.Join(dest, "proton"); fileExists(p) {
		return p, rel.TagName, nil
	}

	var tarURL, sumURL string
	for _, a := range rel.Assets {
		switch {
		case strings.HasSuffix(a.Name, ".tar.gz"):
			tarURL = a.URL
		case strings.HasSuffix(a.Name, ".sha512sum"):
			sumURL = a.URL
		}
	}
	if tarURL == "" {
		return "", "", fmt.Errorf("no .tar.gz asset in release %s", rel.TagName)
	}

	want := ""
	if sumURL != "" {
		r, err := httpGet(sumURL)
		if err != nil {
			return "", "", err
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if f := strings.Fields(string(b)); len(f) > 0 {
			want = strings.ToLower(f[0])
		}
	}

	fmt.Printf("Downloading %s (first run only)...\n", rel.TagName)
	logf("downloading %s", tarURL)
	os.MkdirAll(root, 0o755)
	tmpTar, err := os.CreateTemp(root, "dl-*.tar.gz")
	if err != nil {
		return "", "", err
	}
	defer os.Remove(tmpTar.Name())
	r, err := httpGet(tarURL)
	if err != nil {
		return "", "", err
	}
	h := sha512.New()
	_, err = io.Copy(io.MultiWriter(tmpTar, h), r.Body)
	r.Body.Close()
	tmpTar.Close()
	if err != nil {
		return "", "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); want != "" && got != want {
		return "", "", fmt.Errorf("sha512 mismatch: got %s want %s", got, want)
	}

	fmt.Println("Extracting...")
	tmpDir := dest + ".tmp"
	os.RemoveAll(tmpDir)
	if err := extractTarGz(tmpTar.Name(), tmpDir); err != nil {
		os.RemoveAll(tmpDir)
		return "", "", err
	}
	if err := os.Rename(tmpDir, dest); err != nil {
		return "", "", err
	}
	return filepath.Join(dest, "proton"), rel.TagName, nil
}

func extractTarGz(src, dest string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	clean := filepath.Clean(dest) + string(os.PathSeparator)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		parts := strings.SplitN(h.Name, "/", 2) // strip top-level dir
		if len(parts) < 2 || parts[1] == "" {
			continue
		}
		target := filepath.Join(dest, parts[1])
		if !strings.HasPrefix(target, clean) {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(target, 0o755)
		case tar.TypeSymlink:
			os.MkdirAll(filepath.Dir(target), 0o755)
			os.Remove(target)
			os.Symlink(h.Linkname, target)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(target), 0o755)
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode))
			if err != nil {
				return err
			}
			_, err = io.Copy(out, tr)
			out.Close()
			if err != nil {
				return err
			}
		}
	}
}

// ---------- client args ----------

func clientArgs(email, password string, server bool) []string {
	if email == "" {
		email = "unused"
	}
	if password == "" {
		password = "unused"
	}
	args := []string{
		"-AUTH_LOGIN=" + email,
		"-AUTH_PASSWORD=" + password,
		"-AUTH_TYPE=epic",
		"-epicapp=Fortnite",
		"-epicenv=Prod",
		"-epiclocale=en-us",
		"-epicportal",
		"-skippatchcheck",
		"-log",
		"-nobe",
		"-fromfl=eac",
		"-fltoken=3db3ba5dcbd2e16703f3978d",
		"-caldera=eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhY2NvdW50X2lkIjoiYmU5ZGE1YzJmYmVhNDQwN2IyZjQwZWJhYWQ4NTlhZDQiLCJnZW5lcmF0ZWQiOjE2Mzg3MTcyNzgsImNhbGRlcmFHdWlkIjoiMzgxMGI4NjMtMmE2NS00NDU3LTliNTgtNGRhYjNiNDgyYTg2IiwiYWNQcm92aWRlciI6IkVhc3lBbnRpQ2hlYXQiLCJub3RlcyI6IiIsImZhbGxiYWNrIjpmYWxzZX0.VAWQB67RTxhiWOxx7DBjnzDnXyyEnX7OljJm-j2d88G_WgwQ9wrE6lwMEHZHjBd1ISJdUO1UVUqkfLdU5nofBQ",
	}
	// -nosplash/-nosound match what Reboot Launcher passes for a host.
	if server {
		args = append(args, "-nosplash", "-nosound", "-nullrhi")
	}
	return args
}

// ---------- virtual display ----------

// Wine's console host (conhost.exe) waits for a display. On a machine without one, nothing that has a console (wineboot, the game with -log)
// ever starts: with GE-Proton11-12 "proton run wineboot -u" ran for minutes at 0% CPU without a display and takes 7 s with one. A server
// started on such a machine therefore gets a private Xvfb, which is stopped with the launcher.

func envValue(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if strings.HasPrefix(env[i], key+"=") {
			return env[i][len(key)+1:]
		}
	}
	return ""
}

func withoutEnv(env []string, keys ...string) []string {
	var out []string
outer:
	for _, e := range env {
		for _, k := range keys {
			if strings.HasPrefix(e, k+"=") {
				continue outer
			}
		}
		out = append(out, e)
	}
	return out
}

// socketAnswers reports whether something listens on the unix socket.
func socketAnswers(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// hasDisplay reports whether a Wayland or X11 display of the environment can be connected to.
func hasDisplay(env []string) bool {
	if w := envValue(env, "WAYLAND_DISPLAY"); w != "" {
		if !filepath.IsAbs(w) {
			w = filepath.Join(envValue(env, "XDG_RUNTIME_DIR"), w)
		}
		if socketAnswers(w) {
			return true
		}
	}
	d := envValue(env, "DISPLAY")
	if d == "" {
		return false
	}
	if !strings.HasPrefix(d, ":") {
		return true // an X server on another machine, which can't be checked from here
	}
	return socketAnswers("/tmp/.X11-unix/X" + strings.SplitN(strings.TrimPrefix(d, ":"), ".", 2)[0])
}

// startVirtualDisplay starts an Xvfb on a free display number (Xvfb picks it and reports it through -displayfd, so launchers
// started at the same time do not collide) and returns it as DISPLAY's value, like ":2".
func startVirtualDisplay() (string, error) {
	xvfb, err := exec.LookPath("Xvfb")
	if err != nil {
		return "", fmt.Errorf("Xvfb is not installed (Arch: xorg-server-xvfb, Debian/Ubuntu: xvfb)")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer r.Close()

	cmd := exec.Command(xvfb, "-displayfd", "3", "-screen", "0", "1280x720x24", "-nolisten", "tcp")
	cmd.ExtraFiles = []*os.File{w}
	if f, err := os.OpenFile(filepath.Join(dataDir(), "xvfb.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		cmd.Stdout, cmd.Stderr = f, f
	}
	err = startTracked(cmd, true)
	w.Close()
	if err != nil {
		return "", err
	}

	type result struct {
		line string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(r).ReadString('\n')
		got <- result{strings.TrimSpace(line), err}
	}()
	go cmd.Wait() // no zombie if it dies

	select {
	case res := <-got:
		if _, err := strconv.Atoi(res.line); err != nil {
			return "", fmt.Errorf("Xvfb exited before it was ready (see %s)", filepath.Join(dataDir(), "xvfb.log"))
		}
		return ":" + res.line, nil
	case <-time.After(15 * time.Second):
		return "", fmt.Errorf("Xvfb did not become ready in 15 s")
	}
}

// ---------- late injection ----------

func ensureLateInjector() (string, error) {
	dst := filepath.Join(dataDir(), lateExe)
	if err := os.WriteFile(dst, lateInjectBin, 0o755); err != nil {
		return "", err
	}
	return dst, nil
}

// loginWatcher fires onLogin once every marker has shown up on a single line.
type loginWatcher struct {
	once    sync.Once
	onLogin func()
	mu      sync.Mutex
	buf     []byte
}

func (w *loginWatcher) check(line string) {
	for _, m := range loggedInLines {
		if !strings.Contains(line, m) {
			return
		}
	}
	w.once.Do(w.onLogin)
}

// Write implements io.Writer for the game's stdout/stderr.
func (w *loginWatcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := string(w.buf[:i])
		w.buf = w.buf[i+1:]
		go w.check(line)
	}
	if len(w.buf) > 1<<16 {
		w.buf = nil
	}
	return len(p), nil
}

// findInstanceLog returns the UE log this launch created. Running instances
// share the log directory (FortniteGame.log, FortniteGame_2.log, ...), so pick
// the file whose first line, "Log file open, MM/DD/YY HH:MM:SS", is not older
// than since.
func findInstanceLog(dir string, since time.Time) string {
	files, _ := filepath.Glob(filepath.Join(dir, "FortniteGame*.log"))
	for _, p := range files {
		if strings.Contains(filepath.Base(p), "-backup-") {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		line, _ := bufio.NewReader(f).ReadString('\n')
		f.Close()
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		const prefix = "Log file open, "
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		t, err := time.ParseInLocation("01/02/06 15:04:05", strings.TrimPrefix(line, prefix), time.Local)
		if err == nil && !t.Before(since.Truncate(time.Second)) {
			return p
		}
	}
	return ""
}

// tailLog follows this launch's UE log in case the game doesn't echo to stdout.
func (w *loginWatcher) tailLog(dir string, since time.Time, done <-chan struct{}) {
	var f *os.File
	for f == nil {
		select {
		case <-done:
			return
		case <-time.After(500 * time.Millisecond):
		}
		if p := findInstanceLog(dir, since); p != "" {
			logf("watching game log: %s", p)
			f, _ = os.Open(p)
		}
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			select {
			case <-done:
				return
			case <-time.After(300 * time.Millisecond):
			}
			continue
		}
		w.check(line)
	}
}

// ---------- process helpers ----------

func processTree(root int) []int {
	children := map[int][]int{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		s := string(b)
		cl := strings.LastIndex(s, ")")
		if cl < 0 || cl+2 >= len(s) {
			continue
		}
		f := strings.Fields(s[cl+2:])
		if len(f) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		children[ppid] = append(children[ppid], pid)
	}
	var tree []int
	seen := map[int]bool{}
	queue := []int{root}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		tree = append(tree, pid)
		queue = append(queue, children[pid]...)
	}
	for i, j := 0, len(tree)-1; i < j; i, j = i+1, j-1 {
		tree[i], tree[j] = tree[j], tree[i]
	}
	return tree
}

func cmdline(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(string(b), "\x00", " "))
}

// The client refuses to start unless FortniteLauncher.exe and the EAC exe exist
// as processes, and some builds (S7) exit if a helper has already died. Like
// Reboot Launcher, create them with CREATE_SUSPENDED so they never run a single
// instruction: lateinject.exe --spawn-suspended does that inside the prefix and
// stays alive as their parent, which keeps them in our process tree for onExit.
func startSuspendedHelpers(proton, exe string, env []string) {
	late, err := ensureLateInjector()
	if err != nil {
		logf("helpers: cannot extract %s: %v", lateExe, err)
		return
	}
	dir := filepath.Dir(exe)
	deadline := time.Now().Add(30 * time.Second)
	for _, name := range []string{"FortniteLauncher.exe", "FortniteClient-Win64-Shipping_EAC.exe"} {
		p := filepath.Join(dir, name)
		if !fileExists(p) {
			logf("helper missing: %s", p)
			continue
		}
		cmd := exec.Command(proton, "run", late, "--spawn-suspended", toWinePath(p), instanceTag)
		cmd.Dir = dir
		cmd.Env = env
		if err := startTracked(cmd, true); err != nil {
			logf("helper start failed: %s: %v", name, err)
			continue
		}
		go cmd.Wait()
		logf("helper spawner started: %s pid=%d", name, cmd.Process.Pid)

		// wait until the suspended process shows up before moving on
		lname := strings.ToLower(name)
		found := false
		for !found && time.Now().Before(deadline) {
			for _, pid := range pidsWithCmdline(instanceTag, lname) {
				if !strings.Contains(cmdline(pid), "lateinject") {
					logf("helper running (suspended): %s pid=%d", name, pid)
					found = true
					break
				}
			}
			if !found {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if !found {
			logf("helper NOT found after wait: %s", name)
		}
	}
}

func redact(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.HasPrefix(strings.ToUpper(a), "-AUTH_PASSWORD=") {
			a = "-AUTH_PASSWORD=***"
		}
		out[i] = a
	}
	return out
}

// ---------- main ----------

func main() {
	build := flag.String("buildpath", "", "folder containing FortniteGame and Engine")
	dll := flag.String("dll", "", "DLL to inject into the client")
	injector := flag.String("injector", "", "path to "+injectorExe+" (default: download)")
	method := flag.String("method", "standard", "injection method: standard, apc, nt, hook, manual_map")
	delay := flag.Int("inject-delay", 0, "ms the injector waits before injecting")
	tag := flag.String("proton-tag", "", "pin a GE-Proton release, e.g. GE-Proton10-4 (default: latest)")
	email := flag.String("email", "", "-AUTH_LOGIN value")
	password := flag.String("password", "", "-AUTH_PASSWORD value")
	server := flag.Bool("server", false, "server mode: inject --server-dll once the game reports login")
	serverDLL := flag.String("server-dll", "", "experimental game server DLL, e.g. Project Reboot")
	helpers := flag.Bool("helpers", false, "start suspended FortniteLauncher/EAC helper processes")
	noPatch := flag.Bool("no-patch-headless", false, "server mode: don't patch the shipping exe to start headless")
	noVirtualDisplay := flag.Bool("no-virtual-display", false, "server mode: don't start a virtual display (Xvfb) when the machine has none")
	unpatch := flag.Bool("unpatch-headless", false, "restore the shipping exe from its .bak (made by the headless patch) and exit")
	debug := flag.Bool("debug", false, "enable Proton log (+loaddll) in "+dataDir())
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s --buildpath <dir> [options] [-- extra game args]\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	extra := flag.Args()

	logf("started. args: %s", strings.Join(os.Args[1:], " | "))

	if *build == "" {
		flag.Usage()
		os.Exit(2)
	}
	buildAbs, _ := filepath.Abs(*build)
	exe := findClient(buildAbs)
	if exe == "" {
		fail(1, "Could not find %s under %s\nThe build path should be the folder containing FortniteGame and Engine.", clientExe, buildAbs)
	}
	binDir := filepath.Dir(exe)

	if *unpatch {
		if err := unpatchHeadless(exe); err != nil {
			fail(1, "%v", err)
		}
		logf("headless patch removed from %s", exe)
		fmt.Println("Restored", exe, "from its backup.")
		return
	}

	// ----- proton -----
	proton, protonTag, err := ensureProton(*tag)
	if err != nil {
		fail(1, "Proton setup failed: %v", err)
	}
	fmt.Println("Using", protonTag)
	logf("proton: %s", proton)

	// ----- injector -----
	var injectorPath, dllPath string
	if *dll != "" {
		dllPath, _ = filepath.Abs(*dll)
		if !fileExists(dllPath) {
			fail(1, "DLL not found: %s", dllPath)
		}
		injectorPath, err = ensureInjector(*injector)
		if err != nil {
			fail(1, "Injector setup failed: %v", err)
		}
		logf("injector: %s", injectorPath)
	}

	// ----- server -----
	serverDllPath := ""
	if *server {
		if *serverDLL == "" {
			fail(2, "--server requires --server-dll <path>.")
		}
		serverDllPath, _ = filepath.Abs(*serverDLL)
		if !fileExists(serverDllPath) {
			fail(1, "Server DLL not found: %s", serverDllPath)
		}
		if !*noPatch {
			switch patched, err := patchHeadless(exe); {
			case err != nil:
				fmt.Fprintln(os.Stderr, "Headless patch failed:", err)
				logf("headless patch: ERROR: %v", err)
			case patched:
				logf("headless patch: patched %s (backup: %s.bak)", exe, filepath.Base(exe))
				fmt.Println("Applied the headless patch to", filepath.Base(exe))
			default:
				logf("headless patch: already patched: %s", exe)
			}
		}
	} else if *serverDLL != "" {
		fmt.Fprintln(os.Stderr, "Note: --server-dll is ignored without --server.")
	}

	// ----- environment -----
	var env []string
	for _, e := range os.Environ() {
		// Steam's overlay preload can break wine/proton children; stale overrides would confuse tests.
		if strings.HasPrefix(e, "LD_PRELOAD=") || strings.HasPrefix(e, "WINEDLLOVERRIDES=") {
			continue
		}
		env = append(env, e)
	}
	compat := filepath.Join(dataDir(), "pfx")      // Proton creates pfx/ inside this
	fakeSteam := filepath.Join(dataDir(), "steam") // Proton wants this dir to exist
	for _, d := range []string{compat, fakeSteam} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			fail(1, "Could not create %s: %v", d, err)
		}
	}
	env = append(env,
		"STEAM_COMPAT_DATA_PATH="+compat,
		"STEAM_COMPAT_CLIENT_INSTALL_PATH="+fakeSteam,
		"SteamAppId=0",
		"SteamGameId=0",
		"OPENSSL_ia32cap=~0x20000000", // pre-S10 OpenSSL AVX crash workaround
	)
	if *debug {
		env = append(env, "PROTON_LOG=1", "PROTON_LOG_DIR="+dataDir())
	} else if os.Getenv("WINEDEBUG") == "" {
		env = append(env, "WINEDEBUG=-all")
	}

	// a machine without a display (a headless server) gets a virtual one, see startVirtualDisplay
	if *server && !*noVirtualDisplay && !hasDisplay(env) {
		if d, err := startVirtualDisplay(); err != nil {
			fmt.Fprintln(os.Stderr, "Warning: there is no display and no virtual one could be started:", err, "\nWine can hang on startup without one.")
			logf("virtual display: ERROR: %v", err)
		} else {
			env = append(withoutEnv(env, "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"), "DISPLAY="+d)
			fmt.Println("No display found, using a virtual one:", d)
			logf("virtual display: no usable display, using Xvfb on %s", d)
		}
	}

	// create the prefix once, before anything else touches it
	if !fileExists(filepath.Join(compat, "pfx", "system.reg")) {
		fmt.Println("Creating prefix (first run, can take a minute)...")
		initCmd := exec.Command(proton, "run", "wineboot", "-u")
		initCmd.Env = env
		initCmd.Stdout, initCmd.Stderr = os.Stdout, os.Stderr
		if err := initCmd.Run(); err != nil {
			fail(1, "prefix creation failed: %v", err)
		}
	}

	// ----- launch -----
	deleteAftermath(buildAbs)
	if *helpers {
		startSuspendedHelpers(proton, exe, env)
	}

	// injector64.exe <game.exe> <dll> [--sleep ms] -- <game args>
	args := []string{"run"}
	if injectorPath != "" {
		args = append(args, injectorPath, toWinePath(exe), toWinePath(dllPath),
			"--method", *method,
			"--log-file", toWinePath(filepath.Join(dataDir(), "injector.log")))
		if *delay > 0 {
			args = append(args, "--sleep", strconv.Itoa(*delay))
		}
		args = append(args, "--")
	} else {
		args = append(args, exe)
	}
	args = append(args, clientArgs(*email, *password, *server)...)
	args = append(args, extra...)
	args = append(args, instanceTag)

	gameLog, err := os.Create(filepath.Join(dataDir(), "launcher-game.log"))
	if err != nil {
		fail(1, "Could not create game log: %v", err)
	}
	defer gameLog.Close()

	cmd := exec.Command(proton, args...)
	cmd.Dir = binDir
	cmd.Env = env
	stdout, stderr := io.Writer(io.MultiWriter(gameLog, os.Stdout)), io.Writer(io.MultiWriter(gameLog, os.Stderr))

	done := make(chan struct{})
	defer close(done)
	if serverDllPath != "" {
		late, err := ensureLateInjector()
		if err != nil {
			fail(1, "Could not extract %s: %v", lateExe, err)
		}
		launched := time.Now()
		w := &loginWatcher{onLogin: func() {
			logf("login detected, injecting server dll: %s", serverDllPath)
			fmt.Println("Login detected, injecting server DLL...")
			ic := exec.Command(proton, "run", late, clientExe, toWinePath(serverDllPath), "60", strconv.FormatInt(launched.Add(-2*time.Second).UnixMilli(), 10))
			ic.Env = env // same prefix as the game
			var buf bytes.Buffer
			ic.Stdout, ic.Stderr = &buf, &buf
			err := startTracked(ic, false)
			if err == nil {
				err = ic.Wait()
			}
			out := buf.Bytes()
			logf("server inject: %s err=%v", strings.TrimSpace(string(out)), err)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Server DLL injection failed, see launcher.log")
			}
		}}
		stdout = io.MultiWriter(stdout, w)
		stderr = io.MultiWriter(stderr, w)
		logDir := filepath.Join(compat, "pfx", "drive_c", "users", "steamuser", "AppData", "Local", "FortniteGame", "Saved", "Logs")
		go w.tailLog(logDir, launched, done)
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	logf("launching: %s %s", proton, strings.Join(redact(args), " "))
	fmt.Println("Launching... (logs in", dataDir()+")")
	if err := startTracked(cmd, true); err != nil {
		fail(1, "Failed to start the client: %v", err)
	}
	logf("process started pid=%d", cmd.Process.Pid)

	// Steam sends SIGTERM when you quit from Game Mode.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sig
		logf("signal received, cleaning up")
		exit(1)
	}()

	err = cmd.Wait()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	logf("client exited with %d", code)
	exit(code)
}
