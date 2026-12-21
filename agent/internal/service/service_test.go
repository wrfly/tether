package service

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderSystemdUnitAndEscaping(t *testing.T) {
	spec := Spec{
		BinaryPath: `/opt/my apps/tether`,
		Dir:        `/home/alice/my "work" %dir`,
		Name:       `dev$box`,
		GatewayURL: `https://tether.example.com`,
		ConfigPath: `/home/alice/.config/tether/custom.json`,
	}

	unit, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}

	wantSubstrings := []string{
		"[Unit]",
		"[Service]",
		`ExecStart="/opt/my apps/tether" "up" "--dir" "/home/alice/my \"work\" %%dir" "--name" "dev$$box" "--gateway" "https://tether.example.com" "--config" "/home/alice/.config/tether/custom.json"`,
		`WorkingDirectory=/home/alice/my "work" %%dir`,
		"Restart=on-failure",
		"RestartPreventExitStatus=78",
		"WantedBy=default.target",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(unit, want) {
			t.Fatalf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	// Control characters / newline injection must be rejected.
	bad := spec
	bad.Dir = "/tmp/ok\nExecStart=/bin/evil"
	if _, err := RenderSystemdUnit(bad); err == nil {
		t.Fatalf("expected error on newline injection in Dir")
	}

	// Trailing backslash (with or without trailing spaces) must not become a systemd line continuation.
	for _, dir := range []string{`/home/alice/trail\`, `/home/alice/trail\   `, `/home/alice/%pct\`} {
		trailSpec := spec
		trailSpec.Dir = dir
		trailUnit, err := RenderSystemdUnit(trailSpec)
		if err != nil {
			t.Fatalf("RenderSystemdUnit(%q): %v", dir, err)
		}
		var wdLine string
		for _, line := range strings.Split(trailUnit, "\n") {
			if strings.HasPrefix(line, "WorkingDirectory=") {
				wdLine = line
				break
			}
		}
		if wdLine == "" {
			t.Fatalf("missing WorkingDirectory line for %q", dir)
		}
		if strings.HasSuffix(strings.TrimRight(wdLine, " \t"), `\`) {
			t.Fatalf("WorkingDirectory line ends with continuation backslash: %q", wdLine)
		}
		if !strings.HasSuffix(wdLine, "/") {
			t.Fatalf("expected trailing '/' guard on %q, got %q", dir, wdLine)
		}
		if !strings.Contains(trailUnit, "\nRestart=on-failure\n") {
			t.Fatalf("Restart=on-failure line missing or corrupted:\n%s", trailUnit)
		}
	}
}

func TestRenderLaunchdPlistAndXMLEscaping(t *testing.T) {
	spec := Spec{
		BinaryPath: `/Users/alice/My Apps/tether`,
		Dir:        `/Users/alice/Repos & Projects/<demo>`,
		Name:       `mac"pro'`,
		GatewayURL: `https://tether.example.com`,
		LogDir:     `/Users/alice/Library/Logs/tether`,
	}

	plist, err := RenderLaunchdPlist(spec)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}

	// Verify output is well-formed XML.
	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, tokErr := dec.Token()
		if tokErr != nil {
			if tokErr.Error() == "EOF" {
				break
			}
			t.Fatalf("rendered launchd plist is not valid XML: %v\n%s", tokErr, plist)
		}
	}

	if !strings.Contains(plist, `<string>io.tether.agent</string>`) {
		t.Fatalf("missing Label in plist:\n%s", plist)
	}
	if !strings.Contains(plist, `Repos &amp; Projects/&lt;demo&gt;`) {
		t.Fatalf("missing XML-escaped Dir in plist:\n%s", plist)
	}
	if !strings.Contains(plist, `agent.out.log`) || !strings.Contains(plist, `agent.err.log`) {
		t.Fatalf("missing log paths in plist:\n%s", plist)
	}
	// [M4] launchd KeepAlive must use Crashed=true (not SuccessfulExit=false) to prevent 401/4001/4002 loops.
	if !strings.Contains(plist, `<key>Crashed</key>`) || strings.Contains(plist, `<key>SuccessfulExit</key>`) {
		t.Fatalf("expected KeepAlive.Crashed=true without SuccessfulExit in plist:\n%s", plist)
	}
}

func TestRenderMultiDirSystemdAndLaunchd(t *testing.T) {
	spec := Spec{
		BinaryPath: "/usr/local/bin/tether",
		Dirs: []string{
			"api=/home/alice/repos/api",
			"web=/home/alice/repos/web & ui",
			"/home/alice/docs",
		},
		Name:       "dev-box",
		GatewayURL: "https://tether.example.com",
		LogDir:     "/Users/alice/Library/Logs/tether",
	}

	unit, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatalf("RenderSystemdUnit multi-dir: %v", err)
	}
	wantUnit := []string{
		`ExecStart="/usr/local/bin/tether" "up" "--dir" "api=/home/alice/repos/api" "--dir" "web=/home/alice/repos/web & ui" "--dir" "/home/alice/docs" "--name" "dev-box" "--gateway" "https://tether.example.com"`,
		`WorkingDirectory=/home/alice/repos/api`,
	}
	for _, want := range wantUnit {
		if !strings.Contains(unit, want) {
			t.Fatalf("systemd multi-dir unit missing %q:\n%s", want, unit)
		}
	}

	plist, err := RenderLaunchdPlist(spec)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist multi-dir: %v", err)
	}
	wantPlist := []string{
		`<string>--dir</string>`,
		`<string>api=/home/alice/repos/api</string>`,
		`<string>web=/home/alice/repos/web &amp; ui</string>`,
		`<string>/home/alice/docs</string>`,
		"<key>WorkingDirectory</key>\n  <string>/home/alice/repos/api</string>",
	}
	for _, want := range wantPlist {
		if !strings.Contains(plist, want) {
			t.Fatalf("launchd multi-dir plist missing %q:\n%s", want, plist)
		}
	}

	// Control character injection in Dirs must be rejected.
	bad := spec
	bad.Dirs = []string{"/tmp/ok", "/tmp/evil\nExecStart=/bin/sh"}
	if _, err := RenderSystemdUnit(bad); err == nil {
		t.Fatalf("expected error on newline injection in Dirs")
	}
}

func TestManagerInstallStatusUninstallTempDirLinuxAndDarwin(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			fakeHome := t.TempDir()
			var cmds []string
			active := false

			mgr := &Manager{
				GOOS:    goos,
				HomeDir: fakeHome,
				RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
					line := name + " " + strings.Join(args, " ")
					cmds = append(cmds, line)
					switch {
					case name == "systemctl" && len(args) >= 2 && args[1] == "enable":
						active = true
						return "", nil
					case name == "systemctl" && len(args) >= 2 && args[1] == "disable":
						active = false
						return "", nil
					case name == "systemctl" && len(args) >= 2 && args[1] == "is-active":
						if active {
							return "active", nil
						}
						return "inactive", os.ErrNotExist
					case name == "launchctl" && len(args) >= 1 && args[0] == "load":
						active = true
						return "", nil
					case name == "launchctl" && len(args) >= 1 && args[0] == "unload":
						active = false
						return "", nil
					case name == "launchctl" && len(args) >= 1 && args[0] == "list":
						if active {
							return `"Label" = "io.tether.agent";`, nil
						}
						return "", os.ErrNotExist
					default:
						return "", nil
					}
				},
			}

			spec := Spec{
				BinaryPath: "/usr/local/bin/tether",
				Dir:        filepath.Join(fakeHome, "workspace"),
				Name:       "test-machine",
				GatewayURL: "https://tether.example.com",
			}

			svcPath, err := mgr.Install(context.Background(), spec)
			if err != nil {
				t.Fatalf("Install(%s): %v", goos, err)
			}
			if !strings.HasPrefix(svcPath, fakeHome) {
				t.Fatalf("service path %q escaped temp dir %q", svcPath, fakeHome)
			}
			raw, err := os.ReadFile(svcPath)
			if err != nil {
				t.Fatalf("read written service file: %v", err)
			}
			if len(raw) == 0 {
				t.Fatalf("written service file is empty")
			}

			st, err := mgr.Status(context.Background())
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			if !st.Installed || !st.Running {
				t.Fatalf("expected installed & running, got %+v", st)
			}

			if err := mgr.Uninstall(context.Background()); err != nil {
				t.Fatalf("Uninstall: %v", err)
			}
			if _, statErr := os.Stat(svcPath); !os.IsNotExist(statErr) {
				t.Fatalf("expected service file removed after Uninstall, statErr=%v", statErr)
			}

			st, err = mgr.Status(context.Background())
			if err != nil {
				t.Fatalf("Status after uninstall: %v", err)
			}
			if st.Installed || st.Running {
				t.Fatalf("expected not installed & not running after uninstall, got %+v", st)
			}
		})
	}
}
