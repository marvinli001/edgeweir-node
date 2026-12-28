package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/engine"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	"github.com/marvinli001/edgeweir-node/internal/sidecar"
	"github.com/marvinli001/edgeweir-node/internal/testutil/childproc"
)

var inspectUpgradeChild = func() error { return nil }

// The real test executable doubles as an independently started agent process.
func TestMain(m *testing.M) {
	if err := sidecar.ClearInheritedCapabilities(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(44)
	}
	if len(os.Args) == 3 && os.Args[1] == "version" && os.Args[2] == "--sidecar-capabilities" {
		if !sidecar.CapabilityHandoffSupported() {
			os.Exit(1)
		}
		fmt.Fprintln(os.Stdout, sidecar.CapabilityHandoff)
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == sidecar.ChildCommand {
		os.Exit(sidecar.RunChild(nil, os.Stderr))
	}
	if os.Getenv("EDGEWEIR_UPGRADE_TEST_CHILD") == "1" {
		if err := inspectUpgradeChild(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(45)
		}
		lua := ""
		for i := 0; i < len(os.Args)-1; i++ {
			if os.Args[i] == "--lua-dir" {
				lua = os.Args[i+1]
			}
		}
		raw, _ := os.ReadFile(filepath.Join(lua, "version"))
		v := strings.TrimSpace(string(raw))
		socket := os.Getenv("EDGEWEIR_SUPERVISOR_SOCKET")
		if v == "fail" {
			_ = os.WriteFile(filepath.Join(filepath.Dir(socket), "config", "current.binpb"), []byte("bad candidate"), 0600)
			os.Exit(42)
		}
		if v == "usage" || v == "crash" || v == "decommissioned" {
			f, _ := os.OpenFile(filepath.Join(filepath.Dir(socket), "starts"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
			_, _ = f.WriteString("start\n")
			_ = f.Close()
			if v == "usage" {
				os.Exit(2)
			}
			if v == "decommissioned" {
				os.Exit(ExitDecommissioned)
			}
			os.Exit(1)
		}
		client := NewClient(socket)
		if os.Getenv("EDGEWEIR_UPGRADE_TEST_ENGINE") == "1" {
			// Like the agent: OpenResty of the supervisor, started (or
			// reloaded) once the configuration is installed.
			deadline, _ := time.Parse(time.RFC3339Nano, os.Getenv("EDGEWEIR_UPGRADE_TEST_DEADLINE"))
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			if !client.Engine(ctx) || NewRemoteEngine(socket, nil).Reload(ctx) != nil {
				os.Exit(43)
			}
			cancel()
		}
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = client.Healthy(ctx, v)
			cancel()
			time.Sleep(50 * time.Millisecond)
		}
	}
	childproc.UnignoreSIGHUP()
	os.Exit(m.Run())
}
func wait(t *testing.T, fn func() bool) {
	t.Helper()
	childproc.Wait(t, "the condition", fn)
}
func fixture(t *testing.T) (Options, *Client) {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "ew-up-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	t.Setenv("EDGEWEIR_UPGRADE_TEST_CHILD", "1")
	t.Setenv("EDGEWEIR_UPGRADE_TEST_DEADLINE", childproc.Deadline(t).Format(time.RFC3339Nano))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lua := filepath.Join(root, "base-lua")
	_ = os.MkdirAll(lua, 0700)
	_ = os.WriteFile(filepath.Join(lua, "version"), []byte("0.1.0"), 0600)
	_ = os.MkdirAll(filepath.Join(root, "config"), 0700)
	_ = os.WriteFile(filepath.Join(root, "config", "current.binpb"), []byte("original LKG"), 0600)
	// A candidate that fails exits; the trial timeout only has to outlast
	// a slow start of a healthy one.
	opts := Options{Trust: Trust{StateDir: root}, Executable: exe, LuaDir: lua, Version: "0.1.0", Output: io.Discard, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StableWindow: 100 * time.Millisecond, TrialTimeout: time.Until(childproc.Deadline(t))}
	if os.Getenv("EDGEWEIR_UPGRADE_TEST_FILECAPS") == "1" {
		opts.Output = os.Stderr
	}
	opts.prepare = func(_ context.Context, o Trust, t Task) (Bundle, error) {
		dir := filepath.Join(o.StateDir, "upgrades", "releases", t.ID)
		if err := os.MkdirAll(filepath.Join(dir, "lua"), 0700); err != nil {
			return Bundle{}, err
		}
		raw, err := os.ReadFile(exe)
		if err != nil {
			return Bundle{}, err
		}
		if err = fsutil.WriteFileAtomic(filepath.Join(dir, "edgeweir-node"), raw, 0700); err != nil {
			return Bundle{}, err
		}
		v := t.Version
		if v == "0.3.0" {
			v = "fail"
		}
		if err = fsutil.WriteFileAtomic(filepath.Join(dir, "lua", "version"), []byte(v), 0600); err != nil {
			return Bundle{}, err
		}
		return Bundle{TaskID: t.ID, Version: t.Version, Dir: dir, SHA256: strings.Repeat("a", 64)}, nil
	}
	return opts, NewClient(Socket(root))
}
func launch(t *testing.T, opts Options, client *Client) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, opts) }()
	wait(t, func() bool { _, err := client.Result(context.Background()); return err == nil })
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Until(childproc.Deadline(t))):
			t.Error("supervisor did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}
func TestUpgradeResultSurvivesRestartAndFailedAckThenRollsBackStartupFailure(t *testing.T) {
	opts, client := fixture(t)
	stop := launch(t, opts, client)
	id := "11111111-1111-4111-8111-111111111111"
	if err := client.Stage(context.Background(), Task{ID: id, Version: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { r, e := client.Result(context.Background()); return e == nil && r != nil && r.Success })
	stop()
	stop = launch(t, opts, client)
	r, err := client.Result(context.Background())
	if err != nil || r == nil || r.TaskID != id || !r.Success {
		t.Fatalf("lost successful result: %+v %v", r, err)
	}
	state := filepath.Join(opts.Trust.StateDir, "upgrades", "state.json")
	if err = os.Rename(state, state+".backup"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err = client.Ack(context.Background(), id); err == nil {
		t.Fatal("ack succeeded despite an unwritable journal")
	}
	r, err = client.Result(context.Background())
	if err != nil || r == nil || r.TaskID != id {
		t.Fatal("failed ACK erased the result from memory")
	}
	_ = os.Remove(state)
	_ = os.Rename(state+".backup", state)
	if err = client.Ack(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	bad := "22222222-2222-4222-8222-222222222222"
	if err = client.Stage(context.Background(), Task{ID: bad, Version: "0.3.0"}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool {
		r, e := client.Result(context.Background())
		return e == nil && r != nil && r.TaskID == bad
	})
	r, err = client.Result(context.Background())
	if err != nil || r.Success || !r.RolledBack {
		t.Fatalf("failed candidate was not rolled back: %+v %v", r, err)
	}
	raw, err := os.ReadFile(filepath.Join(opts.Trust.StateDir, "config", "current.binpb"))
	if err != nil || string(raw) != "original LKG" {
		t.Fatalf("LKG not restored: %q %v", raw, err)
	}
	raw, err = os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var j journal
	if err = json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	if j.Active.Version != "0.2.0" || j.Pending != nil {
		t.Fatalf("wrong active version: %+v", j)
	}
	stop()
}
func TestRestartDuringTrialFailsClosed(t *testing.T) {
	opts, client := fixture(t)
	candidate, err := opts.prepare(context.Background(), opts.Trust, Task{ID: "33333333-3333-4333-8333-333333333333", Version: "0.2.0"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{opts: opts, state: journal{Version: 1}}
	if err = s.backupConfig(candidate); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(opts.Trust.StateDir, "config", "current.binpb"), []byte("trial changes"), 0600)
	if err = s.persist(journal{Version: 1, Pending: &pending{Candidate: candidate, Phase: "trial", StartedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	stop := launch(t, opts, client)
	defer stop()
	r, err := client.Result(context.Background())
	if err != nil || r == nil || r.Success || !r.RolledBack {
		t.Fatalf("restart committed trial: %+v %v", r, err)
	}
	raw, _ := os.ReadFile(filepath.Join(opts.Trust.StateDir, "config", "current.binpb"))
	if string(raw) != "original LKG" {
		t.Fatalf("restart did not restore config: %s", raw)
	}
}

func TestNewBaseInstallationSupersedesOldActiveBundle(t *testing.T) {
	opts, client := fixture(t)
	stop := launch(t, opts, client)
	if err := client.Stage(context.Background(), Task{ID: "55555555-5555-4555-8555-555555555555", Version: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { r, err := client.Result(context.Background()); return err == nil && r != nil && r.Success })
	stop()
	// A system-package/image update changes the base fingerprint; a plain restart does not.
	opts.Version = "0.4.0"
	if err := os.WriteFile(filepath.Join(opts.LuaDir, "version"), []byte("0.4.0"), 0600); err != nil {
		t.Fatal(err)
	}
	stop = launch(t, opts, client)
	defer stop()
	raw, err := os.ReadFile(filepath.Join(opts.Trust.StateDir, "upgrades", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var j journal
	if err = json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	if j.Result == nil || j.Result.Success || j.Result.ErrorCode != "upgrade_interrupted" {
		t.Fatal("base installation reported the superseded upgrade as successful")
	}
	if j.Active.Dir != "" || j.Previous.Version != "0.2.0" || j.BaseDigest == "" {
		t.Fatalf("old bundle shadowed the new base installation: %+v", j)
	}
}

// TestUsageExitStopsTheSupervisor (P1-62): a node that exits with status 2
// (invalid flags or local settings) is not started again every two
// seconds; the supervisor stops with ErrUsage.
func TestUsageExitStopsTheSupervisor(t *testing.T) {
	opts, _ := fixture(t)
	_ = os.WriteFile(filepath.Join(opts.LuaDir, "version"), []byte("usage"), 0600)
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUsage) {
			t.Fatalf("Run = %v, want ErrUsage", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor kept restarting the node")
	}
	if raw, _ := os.ReadFile(filepath.Join(opts.Trust.StateDir, "starts")); strings.Count(string(raw), "start") != 1 {
		t.Fatalf("node started %d times", strings.Count(string(raw), "start"))
	}
}

// A decommissioned node (status 3) is not started again either; the
// supervisor stops with ErrDecommissioned (the command exits with 3).
func TestDecommissionedExitStopsTheSupervisor(t *testing.T) {
	opts, _ := fixture(t)
	_ = os.WriteFile(filepath.Join(opts.LuaDir, "version"), []byte("decommissioned"), 0600)
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrDecommissioned) {
			t.Fatalf("Run = %v, want ErrDecommissioned", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor kept restarting the node")
	}
	if raw, _ := os.ReadFile(filepath.Join(opts.Trust.StateDir, "starts")); strings.Count(string(raw), "start") != 1 {
		t.Fatalf("node started %d times", strings.Count(string(raw), "start"))
	}
}

// Status 3 only when the unit says it stops on it: a 1.6.x unit and
// supervisor (upgraded in place) restart 3 and stop on 2.
func TestDecommissionedExit(t *testing.T) {
	for env, want := range map[string]int{"": 2, "1": 2, "3": ExitDecommissioned} {
		t.Setenv(DecommissionedExitEnv, env)
		if got := DecommissionedExit(); got != want {
			t.Errorf("%s=%q: DecommissionedExit() = %d, want %d", DecommissionedExitEnv, env, got, want)
		}
	}
}

// TestCrashingNodeIsRestartedWithBackoff (P1-62): a node that keeps exiting
// right after its start is restarted after 2 s, then 4 s, ... (at most a
// minute), not every 2 s.
func TestCrashingNodeIsRestartedWithBackoff(t *testing.T) {
	opts, client := fixture(t)
	_ = os.WriteFile(filepath.Join(opts.LuaDir, "version"), []byte("crash"), 0600)
	stop := launch(t, opts, client)
	time.Sleep(7500 * time.Millisecond)
	stop()
	// Starts at 0 s, 2 s and 6 s, each up to 250 ms later (every 2 s: also at 4 s).
	if raw, _ := os.ReadFile(filepath.Join(opts.Trust.StateDir, "starts")); strings.Count(string(raw), "start") != 3 {
		t.Fatalf("node started %d times in 7.5 s", strings.Count(string(raw), "start"))
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.2.3", "1.2.3", 0, true},
		{"1.2.3", "1.2.4", -1, true},
		{"1.10.0", "1.9.9", 1, true},
		{"2.0.0", "10.0.0", -1, true},
		{"1.0.0-rc.1", "1.0.0", -1, true},
		{"1.0.0-rc.1+g123", "1.0.0", -1, true},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1, true},
		{"1.0.0-alpha", "1.0.0-1", 1, true},
		{"1.0.0-rc.1", "1.0.0-rc.1.1", -1, true},
		{"dev", "1.0.0", 0, false},
		{"1.0.0", "", 0, false},
	} {
		if got, ok := compareVersions(c.a, c.b); got != c.want || ok != c.ok {
			t.Errorf("compareVersions(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

// TestDowngradeIsRefused (P1-62): an upgrade task for an older version
// than the active one fails unless the node allows downgrades.
func TestDowngradeIsRefused(t *testing.T) {
	opts, client := fixture(t)
	stop := launch(t, opts, client)
	id := "44444444-4444-4444-8444-444444444444"
	if err := client.Stage(context.Background(), Task{ID: id, Version: "0.0.9"}); err != nil {
		t.Fatal(err)
	}
	r, err := client.Result(context.Background())
	if err != nil || r == nil || r.TaskID != id || r.Success || !strings.Contains(r.Message, "refusing to downgrade from 0.1.0 to 0.0.9") {
		t.Fatalf("result = %+v, %v", r, err)
	}
	stop()
	opts.AllowDowngrade = true
	stop = launch(t, opts, client)
	defer stop()
	if err := client.Ack(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	other := "55555555-5555-4555-8555-555555555555"
	if err := client.Stage(context.Background(), Task{ID: other, Version: "0.0.9"}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool {
		r, e := client.Result(context.Background())
		return e == nil && r != nil && r.TaskID == other
	})
	if r, _ := client.Result(context.Background()); !r.Success {
		t.Fatalf("allowed downgrade failed: %+v", r)
	}
}

// fakeNginx writes an nginx stand-in that records its pid at start and
// every SIGHUP, answers -t, and stops on SIGQUIT.
func fakeNginx(t *testing.T, dir string) (bin string, pids func() []string, hups func() int) {
	t.Helper()
	bin = filepath.Join(dir, "nginx")
	script := `#!/bin/sh
for a in "$@"; do [ "$a" = "-t" ] && exit 0; done
# Signal handlers first: a reload may follow as soon as the pid is there.
trap 'exit 0' QUIT TERM
trap 'echo hup >> "` + dir + `/hups"' HUP
echo $$ >> "` + dir + `/pids"
while :; do sleep 0.05; done
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	pids = func() []string {
		raw, _ := os.ReadFile(filepath.Join(dir, "pids"))
		return strings.Fields(string(raw))
	}
	hups = func() int {
		raw, _ := os.ReadFile(filepath.Join(dir, "hups"))
		return strings.Count(string(raw), "hup")
	}
	return bin, pids, hups
}

func alive(pid string) bool {
	n, err := strconv.Atoi(pid)
	if err != nil {
		return false
	}
	return syscall.Kill(n, 0) == nil
}

// TestOpenRestyOutlivesTheNodeProcess (P1-62): the supervisor runs
// OpenResty for its children. An upgrade trial and its commit reload the
// same OpenResty; a rollback to an older version stops it first (that
// version may run OpenResty itself) and the restored child starts it
// again; the supervisor stops it last.
func TestOpenRestyOutlivesTheNodeProcess(t *testing.T) {
	opts, client := fixture(t)
	t.Setenv("EDGEWEIR_UPGRADE_TEST_ENGINE", "1")
	bin, pids, hups := fakeNginx(t, opts.Trust.StateDir)
	opts.Engine = &engine.Config{Bin: bin, Prefix: opts.Trust.StateDir, Conf: filepath.Join(opts.Trust.StateDir, "nginx.conf"),
		Managed: true, StopTimeout: 2 * time.Second, Logger: opts.Log}
	stop := launch(t, opts, client)
	childproc.Wait(t, "OpenResty to start", func() bool { return len(pids()) == 1 })
	first := pids()[0]

	up := "66666666-6666-4666-8666-666666666666"
	if err := client.Stage(context.Background(), Task{ID: up, Version: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	childproc.Wait(t, "the upgrade to succeed", func() bool {
		r, e := client.Result(context.Background())
		return e == nil && r != nil && r.Success
	})
	// The candidate reloaded before it reported healthy; the fake records
	// the SIGHUP once its current sleep returns.
	childproc.Wait(t, "the reload of the upgrade (SIGHUP)", func() bool { return hups() >= 1 })
	if got := pids(); len(got) != 1 || !alive(first) || hups() < 1 {
		t.Fatalf("after the upgrade: OpenResty pids %v (alive %v), reloads %d", got, alive(first), hups())
	}
	if err := client.Ack(context.Background(), up); err != nil {
		t.Fatal(err)
	}

	bad := "77777777-7777-4777-8777-777777777777"
	if err := client.Stage(context.Background(), Task{ID: bad, Version: "0.3.0"}); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool {
		r, e := client.Result(context.Background())
		return e == nil && r != nil && r.TaskID == bad
	})
	if r, _ := client.Result(context.Background()); !r.RolledBack {
		t.Fatalf("result = %+v", r)
	}
	wait(t, func() bool { return len(pids()) == 2 })
	second := pids()[1]
	if alive(first) || !alive(second) {
		t.Fatalf("rollback: first OpenResty alive %v, second %v", alive(first), alive(second))
	}
	stop()
	if alive(second) {
		t.Fatal("OpenResty still runs after the supervisor stopped")
	}
}

// TestRemoteEngine: a child's engine tests and reloads through the
// supervisor and hears when OpenResty restarted (its shared dicts are
// empty then).
func TestRemoteEngine(t *testing.T) {
	opts, client := fixture(t)
	t.Setenv("EDGEWEIR_UPGRADE_TEST_ENGINE", "1")
	bin, pids, _ := fakeNginx(t, opts.Trust.StateDir)
	opts.Engine = &engine.Config{Bin: bin, Prefix: opts.Trust.StateDir, Conf: filepath.Join(opts.Trust.StateDir, "nginx.conf"),
		Managed: true, StopTimeout: 2 * time.Second, Logger: opts.Log}
	launch(t, opts, client)
	wait(t, func() bool { return len(pids()) == 1 })
	remote := NewRemoteEngine(Socket(opts.Trust.StateDir), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The first pid can appear before the supervisor consumes Started.
	// A notification for that start must not satisfy the restart assertion.
	wait(t, func() bool {
		running, starts, err := client.EngineStatus(ctx)
		return err == nil && running && starts == 1
	})
	go func() { _ = remote.Run(ctx) }()
	if err := remote.Test(ctx, filepath.Join(opts.Trust.StateDir, "nginx.conf")); err != nil {
		t.Fatal(err)
	}
	if err := remote.Test(ctx, "relative.conf"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative path: %v", err)
	}
	if err := remote.Reload(ctx); err != nil || !remote.Running() {
		t.Fatalf("reload: %v, running %v", err, remote.Running())
	}
	time.Sleep(1500 * time.Millisecond) // Run has read the start count
	pid, _ := strconv.Atoi(pids()[0])
	_ = syscall.Kill(pid, syscall.SIGKILL)
	select {
	case <-remote.Started():
	case <-time.After(10 * time.Second):
		t.Fatal("no Started after OpenResty restarted")
	}
	if len(pids()) != 2 {
		t.Fatalf("pids %v", pids())
	}
}
