package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry locations where Chromium-based browsers look for native
// messaging hosts. Opera and Vivaldi read Chrome's key.
var browserKeys = []string{
	`Software\Google\Chrome`,
	`Software\Chromium`,
	`Software\Microsoft\Edge`,
	`Software\BraveSoftware\Brave-Browser`,
}

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func install() error {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, "browser-vpn-host.exe")
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(dst)) {
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			// Still running in a browser: move it aside, Windows allows that.
			if err := os.Rename(dst, fmt.Sprintf("%s.old-%d", dst, time.Now().Unix())); err != nil {
				return fmt.Errorf("the old helper is in use; close the browser and run install again (%v)", err)
			}
		}
		if err := copyFile(self, dst); err != nil {
			return err
		}
	}
	// Clean up helpers moved aside by earlier installs, where possible.
	if old, _ := filepath.Glob(dst + ".old-*"); len(old) > 0 {
		for _, f := range old {
			os.Remove(f)
		}
	}

	manifest := map[string]any{
		"name":            hostName,
		"description":     "Browser VPN helper: runs a WireGuard or OpenVPN tunnel for the browser only",
		"path":            dst,
		"type":            "stdio",
		"allowed_origins": []string{"chrome-extension://" + extensionID + "/"},
	}
	mpath := filepath.Join(dir, hostName+".json")
	b, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(mpath, b, 0o644); err != nil {
		return err
	}
	for _, base := range browserKeys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\NativeMessagingHosts\`+hostName, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("registering with %s: %w", base, err)
		}
		err = k.SetStringValue("", mpath)
		k.Close()
		if err != nil {
			return err
		}
	}

	fmt.Println("Browser VPN helper installed.")
	fmt.Println("  Program:  " + dst)
	fmt.Println("  Manifest: " + mpath)
	fmt.Println("  Registered for Chrome, Chromium, Edge and Brave (current user only, no admin rights).")
	fmt.Println()
	fmt.Println("Next: open chrome://extensions, turn on Developer mode, click \"Load unpacked\"")
	fmt.Println("and choose the extracted \"extension\" folder.")
	fmt.Println("To remove the helper later, run: \"" + dst + "\" uninstall")
	return nil
}

func uninstall() error {
	for _, base := range browserKeys {
		registry.DeleteKey(registry.CURRENT_USER, base+`\NativeMessagingHosts\`+hostName)
	}
	if _, err := os.Stat(dockerExe()); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if out, err := dockerRun(ctx, nil, "ps", "-aq", "--filter", "label="+containerLabel+"=1"); err == nil {
			for _, id := range strings.Fields(out) {
				dockerRun(ctx, nil, "rm", "-f", id)
			}
		}
		if out, err := dockerRun(ctx, nil, "images", imageRepo, "--format", "{{.Repository}}:{{.Tag}}"); err == nil {
			for _, img := range strings.Fields(out) {
				dockerRun(ctx, nil, "rmi", img)
			}
		}
	}
	dir := dataDir()
	self, _ := os.Executable()
	entries, _ := os.ReadDir(dir)
	left := false
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if strings.EqualFold(p, self) || os.RemoveAll(p) != nil {
			left = true
		}
	}
	if !left {
		os.Remove(dir)
	}
	fmt.Println("Browser VPN helper removed from Chrome, Chromium, Edge and Brave.")
	if left {
		fmt.Println("Delete this folder to finish: " + dir)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	o, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(o, in); err != nil {
		o.Close()
		return err
	}
	return o.Close()
}
