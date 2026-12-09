package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OpenVPN runs the real openvpn inside a small Docker container. Its tun
// adapter, routes and firewall rules live only inside the container; the
// container publishes a SOCKS5 proxy on 127.0.0.1 for the browser. Windows'
// own network settings are never changed.

//go:embed docker
var dockerFiles embed.FS

const (
	containerLabel = "browser-vpn"
	imageRepo      = "browser-vpn-openvpn"
	connectWait    = 90 * time.Second
)

// Options that only make sense on Windows, or that would break inside the
// container, are dropped from the user's config.
var droppedOptions = map[string]bool{
	"block-outside-dns": true, "register-dns": true, "ip-win32": true,
	"route-method": true, "windows-driver": true, "tap-sleep": true,
	"dhcp-renew": true, "dhcp-release": true, "dhcp-pre-release": true,
	"show-net-up": true, "allow-nonadmin": true, "dev-node": true,
	"user": true, "group": true, "auth-user-pass": true, "service": true,
}

var errDockerMissing = errors.New("OpenVPN profiles need Docker Desktop, which isn't installed on this PC. Install it from https://www.docker.com/products/docker-desktop/ , start it once, then click Reconnect. (WireGuard profiles work without Docker.)")

// Replaced in tests to simulate a PC without Docker.
var (
	lookPath        = exec.LookPath
	programFilesDir = func() string { return os.Getenv("ProgramFiles") }
)

func dockerExe() string {
	if p, err := lookPath("docker"); err == nil {
		return p
	}
	return filepath.Join(programFilesDir(), "Docker", "Docker", "resources", "bin", "docker.exe")
}

func dockerRun(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, dockerExe(), args...)
	hideWindow(cmd)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("docker %s: %s", args[0], lastLines(msg, 6))
	}
	return strings.TrimSpace(out.String()), nil
}

func dockerReady(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err := dockerRun(c, nil, "info", "--format", "{{.ServerVersion}}")
	return err == nil
}

// ensureDocker makes sure the Docker engine answers, starting Docker
// Desktop if it is installed but not running.
func ensureDocker(ctx context.Context, status func(string)) error {
	if _, err := os.Stat(dockerExe()); err != nil {
		return errDockerMissing
	}
	if dockerReady(ctx) {
		return nil
	}
	desktop := filepath.Join(programFilesDir(), "Docker", "Docker", "Docker Desktop.exe")
	if _, err := os.Stat(desktop); err != nil {
		return errors.New("Docker isn't running. Start Docker and try again")
	}
	status("Starting Docker Desktop (this can take a minute)…")
	// Started through explorer.exe so Docker Desktop doesn't belong to this
	// process: it keeps running when the browser closes the helper.
	launcher := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), desktop)
	if err := launcher.Start(); err != nil {
		return fmt.Errorf("couldn't start Docker Desktop: %w", err)
	}
	go launcher.Wait()

	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
		if dockerReady(ctx) {
			return nil
		}
	}
	return errors.New("Docker Desktop didn't start within 3 minutes. Open it, wait until it says it's running, and try again")
}

// buildContext packs the embedded docker/ folder as a tar archive, and
// names the image after its contents so a new helper version rebuilds it.
func buildContext() (tag string, archive []byte, err error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	h := sha256.New()
	err = fs.WalkDir(dockerFiles, "docker", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := dockerFiles.ReadFile(p)
		if err != nil {
			return err
		}
		name := path.Base(p)
		mode := int64(0o644)
		if strings.HasSuffix(name, ".sh") || name == "Dockerfile" {
			data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		}
		if strings.HasSuffix(name, ".sh") || strings.HasPrefix(name, "socksd-") {
			mode = 0o755
		}
		h.Write([]byte(name))
		h.Write(data)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	if err := tw.Close(); err != nil {
		return "", nil, err
	}
	return imageRepo + ":" + hex.EncodeToString(h.Sum(nil))[:12], buf.Bytes(), nil
}

func ensureImage(ctx context.Context, status func(string)) (string, error) {
	tag, archive, err := buildContext()
	if err != nil {
		return "", err
	}
	if _, err := dockerRun(ctx, nil, "image", "inspect", "--format", "{{.Id}}", tag); err == nil {
		return tag, nil
	}
	status("Preparing the OpenVPN engine (first time only, about a minute)…")
	bctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if _, err := dockerRun(bctx, bytes.NewReader(archive), "build", "-t", tag, "-"); err != nil {
		return "", fmt.Errorf("couldn't build the OpenVPN container (it needs the internet the first time): %w", err)
	}
	// Remove images left by older helper versions.
	if out, err := dockerRun(ctx, nil, "images", imageRepo, "--format", "{{.Repository}}:{{.Tag}}"); err == nil {
		for _, old := range strings.Fields(out) {
			if old != tag {
				dockerRun(ctx, nil, "rmi", old)
			}
		}
	}
	return tag, nil
}

// removeStaleContainers deletes containers whose helper process is gone
// (for example after the browser was killed).
func removeStaleContainers(ctx context.Context) {
	out, err := dockerRun(ctx, nil, "ps", "-a", "--filter", "label="+containerLabel+"=1",
		"--format", `{{.Names}}|{{.Label "`+containerLabel+`.pid"}}`)
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		name, pidStr, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		if pid, err := strconv.Atoi(pidStr); err == nil && pid != os.Getpid() && processAlive(pid) {
			continue
		}
		logf("openvpn: removing leftover container %s", name)
		dockerRun(ctx, nil, "rm", "-f", name)
	}
}

func sanitizeOVPN(text string) string {
	var out []string
	inBlock := ""
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if inBlock != "" {
			out = append(out, line)
			if strings.EqualFold(t, "</"+inBlock+">") {
				inBlock = ""
			}
			continue
		}
		if strings.HasPrefix(t, "<") && !strings.HasPrefix(t, "</") && strings.HasSuffix(t, ">") {
			inBlock = strings.ToLower(strings.Trim(t, "<>"))
			out = append(out, line)
			continue
		}
		if f := strings.Fields(t); len(f) > 0 && droppedOptions[strings.ToLower(f[0])] {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

func ovpnNeedsAuth(text string) bool {
	hasLine, hasInline := false, false
	for _, line := range strings.Split(text, "\n") {
		t := strings.ToLower(strings.TrimSpace(line))
		if t == "<auth-user-pass>" {
			hasInline = true
		} else if f := strings.Fields(t); len(f) > 0 && f[0] == "auth-user-pass" {
			hasLine = true
		}
	}
	return hasLine && !hasInline
}

type ovpnTunnel struct {
	name string
	port int
	logs *exec.Cmd

	mu      sync.Mutex
	closing bool
}

func (t *ovpnTunnel) Port() int { return t.port }

func (t *ovpnTunnel) Close() {
	t.mu.Lock()
	t.closing = true
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dockerRun(ctx, nil, "rm", "-f", t.name)
	if t.logs != nil && t.logs.Process != nil {
		t.logs.Process.Kill()
	}
}

func (t *ovpnTunnel) isClosing() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closing
}

// event reports a change after the tunnel is up: "reconnecting",
// "connected" or "down" (with err set).
type eventFunc func(kind string, err error)

func startOpenVPN(ctx context.Context, text, username, password string, status func(string), onEvent eventFunc) (*ovpnTunnel, error) {
	if !strings.Contains(strings.ToLower(text), "client") && !strings.Contains(strings.ToLower(text), "remote") {
		return nil, errors.New("this doesn't look like an OpenVPN client config (.ovpn)")
	}
	if ovpnNeedsAuth(text) && username == "" {
		return nil, errors.New("this profile needs a username and password. Edit the profile and add them")
	}

	status("Checking Docker…")
	if err := ensureDocker(ctx, status); err != nil {
		return nil, err
	}
	tag, err := ensureImage(ctx, status)
	if err != nil {
		return nil, err
	}
	removeStaleContainers(ctx)

	status("Starting OpenVPN…")
	var rnd [4]byte
	rand.Read(rnd[:])
	t := &ovpnTunnel{name: "browser-vpn-" + hex.EncodeToString(rnd[:])}
	fail := func(err error) (*ovpnTunnel, error) {
		t.Close()
		return nil, err
	}
	// No --rm: if OpenVPN exits at once, its log must still be readable to
	// explain why. Close() and removeStaleContainers() remove it.
	if _, err := dockerRun(ctx, nil, "create", "--name", t.name,
		"--label", containerLabel+"=1",
		"--label", containerLabel+".pid="+strconv.Itoa(os.Getpid()),
		"--cap-add=NET_ADMIN", "--device=/dev/net/tun",
		"--dns=1.1.1.1",
		"-p", "127.0.0.1::1080",
		tag); err != nil {
		return nil, err
	}

	// The config goes into the container as a tar stream, so it's never
	// written to disk on Windows.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	files := map[string]string{"vpn/client.ovpn": sanitizeOVPN(text)}
	if username != "" {
		files["vpn/auth.txt"] = username + "\n" + password + "\n"
	}
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: time.Now()})
		tw.Write([]byte(body))
	}
	tw.Close()
	if _, err := dockerRun(ctx, &buf, "cp", "-", t.name+":/"); err != nil {
		return fail(err)
	}
	if _, err := dockerRun(ctx, nil, "start", t.name); err != nil {
		return fail(err)
	}

	pr, pw := io.Pipe()
	t.logs = exec.Command(dockerExe(), "logs", "-f", t.name)
	hideWindow(t.logs)
	t.logs.Stdout, t.logs.Stderr = pw, pw
	if err := t.logs.Start(); err != nil {
		return fail(err)
	}
	go func() { t.logs.Wait(); pw.Close() }()

	ready := make(chan error, 1)
	go t.watch(pr, ready, onEvent)

	select {
	case err := <-ready:
		if err != nil {
			return fail(err)
		}
	case <-time.After(connectWait):
		return fail(fmt.Errorf("OpenVPN didn't connect within %d seconds. Is the server reachable from this network?", int(connectWait.Seconds())))
	case <-ctx.Done():
		return fail(ctx.Err())
	}

	portOut, err := dockerRun(ctx, nil, "port", t.name, "1080/tcp")
	if err != nil {
		return fail(err)
	}
	first, _, _ := strings.Cut(portOut, "\n")
	if i := strings.LastIndex(first, ":"); i >= 0 {
		t.port, _ = strconv.Atoi(strings.TrimSpace(first[i+1:]))
	}
	if t.port == 0 {
		return fail(fmt.Errorf("couldn't find the container's proxy port (%q)", portOut))
	}
	logf("openvpn: connected, proxy on 127.0.0.1:%d", t.port)
	return t, nil
}

// watch reads OpenVPN's log until the container stops.
func (t *ovpnTunnel) watch(r io.Reader, ready chan<- error, onEvent eventFunc) {
	connected, signalled := false, false
	var tail []string
	signal := func(err error) {
		if !signalled {
			signalled = true
			ready <- err
		}
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		logf("openvpn: %s", line)
		tail = append(tail, line)
		if len(tail) > 8 {
			tail = tail[1:]
		}
		switch {
		case strings.Contains(line, "Initialization Sequence Completed"):
			if !connected {
				connected = true
				signal(nil)
			} else {
				onEvent("connected", nil)
			}
		case strings.Contains(line, "AUTH_FAILED"):
			signal(errors.New("the VPN server rejected the username or password"))
		case strings.Contains(line, "Options error"):
			signal(fmt.Errorf("OpenVPN can't use this config: %s", afterMarker(line, "Options error:")))
		case strings.Contains(line, "could not set up the kill switch"):
			signal(errors.New("the container couldn't set up its firewall, so it refused to start"))
		case connected && (strings.Contains(line, "SIGUSR1[soft") || strings.Contains(line, "Restart pause")):
			onEvent("reconnecting", nil)
		}
	}
	if t.isClosing() {
		return
	}
	err := fmt.Errorf("OpenVPN stopped. Last log lines:\n%s", strings.Join(tail, "\n"))
	if !connected {
		signal(err)
	} else {
		onEvent("down", errors.New("OpenVPN stopped unexpectedly"))
	}
}

func afterMarker(line, marker string) string {
	if i := strings.Index(line, marker); i >= 0 {
		return strings.TrimSpace(line[i+len(marker):])
	}
	return line
}

func lastLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
