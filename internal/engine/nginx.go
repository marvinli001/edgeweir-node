// Package engine controls the OpenResty (nginx) process: configuration
// tests, reloads and, in managed mode, supervising nginx as a child
// process of the agent.
//
// Managed mode (--manage-nginx, used by the container image and the
// systemd unit) runs `openresty -g 'daemon off;'` as a child, reloads it
// with SIGHUP, restarts it with exponential backoff if it dies, and stops
// it gracefully (SIGQUIT, then SIGKILL after a timeout) when the agent
// shuts down. Unmanaged mode expects nginx to be run by someone else and
// reloads it with `-s reload` (pid file).
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/nodelog"
)

// Config configures an Nginx engine.
type Config struct {
	// Bin is the openresty/nginx binary (looked up in PATH if relative).
	Bin string
	// Prefix is the nginx prefix directory (-p).
	Prefix string
	// Conf is the absolute path of the main configuration file (-c).
	Conf string
	// Managed runs nginx as a supervised child process.
	Managed bool
	// StaleSockets are unix sockets removed before nginx starts (left over
	// after a crash they would make bind() fail).
	StaleSockets []string
	// StaleSocketGlobs name more of them by pattern.
	StaleSocketGlobs []string
	// StopTimeout bounds graceful shutdown before SIGKILL (default 8s).
	StopTimeout time.Duration
	Logger      *slog.Logger
	// LogSink receives OpenResty's error log messages of level warn and
	// above as node log entries (nodelog.ParseNginx); nil: none.
	LogSink func(nodelog.Entry)
	// DebugSink receives every error log message of every level
	// (nodelog.ParseNginxDebug) for the debug log ring; nil: none.
	DebugSink func(nodelog.Entry)
}

// Nginx implements the engine for OpenResty.
type Nginx struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	proc    *os.Process
	kick    chan struct{}
	started chan struct{}
}

// New returns an engine for cfg.
func New(cfg Config) *Nginx {
	if cfg.StopTimeout == 0 {
		cfg.StopTimeout = 8 * time.Second
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Nginx{
		cfg:     cfg,
		log:     log.With("component", "nginx"),
		kick:    make(chan struct{}, 1),
		started: make(chan struct{}, 1),
	}
}

func (n *Nginx) args(conf string, extra ...string) []string {
	return append([]string{"-p", n.cfg.Prefix, "-c", conf, "-e", "stderr"}, extra...)
}

// Version returns the engine version, e.g. "1.31.1.1" for
// "nginx version: openresty/1.31.1.1".
func (n *Nginx) Version(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, n.cfg.Bin, "-v").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s -v: %w", n.cfg.Bin, err)
	}
	return ParseVersion(string(out)), nil
}

// ParseVersion extracts the version from `nginx -v` output.
func ParseVersion(out string) string {
	line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	if i := strings.LastIndex(line, "/"); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return strings.TrimPrefix(line, "nginx version: ")
}

// ProbeLua actually executes init_by_lua, which nginx -t skips. Only
// locally generated probes may run here. They exit before starting workers.
func (n *Nginx) ProbeLua(ctx context.Context, conf string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.cfg.Bin, n.args(conf, "-g", "daemon off; master_process off;")...)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("OpenResty Lua probe: %w", err)
	}
	if string(out) != "edgeweir-ffi-ok\n" {
		return errors.New("OpenResty did not confirm the FFI symbol")
	}
	return nil
}

// Test runs `openresty -t` against conf. The returned error carries
// nginx's own diagnostics, which are reported to the console verbatim.
func (n *Nginx) Test(ctx context.Context, conf string) error {
	cmd := exec.CommandContext(ctx, n.cfg.Bin, n.args(conf, "-t", "-q")...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nginx configuration test failed: %s", msg)
	}
	return nil
}

// Reload makes nginx pick up the configuration file. In managed mode it
// sends SIGHUP to the child, or starts nginx if it is not running.
func (n *Nginx) Reload(ctx context.Context) error {
	if !n.cfg.Managed {
		out, err := exec.CommandContext(ctx, n.cfg.Bin, n.args(n.cfg.Conf, "-s", "reload")...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("nginx reload failed: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	n.mu.Lock()
	p := n.proc
	n.mu.Unlock()
	if p == nil {
		select {
		case n.kick <- struct{}{}:
		default:
		}
		return nil
	}
	if err := p.Signal(syscall.SIGHUP); err != nil {
		return fmt.Errorf("signal nginx: %w", err)
	}
	return nil
}

// Running reports whether the managed child is running. In unmanaged mode
// it always returns true (the process is not ours to observe).
func (n *Nginx) Running() bool {
	if !n.cfg.Managed {
		return true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.proc != nil
}

// ProcessID returns the managed master's PID, or zero when it is unknown.
func (n *Nginx) ProcessID() int {
	if !n.cfg.Managed {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.proc == nil {
		return 0
	}
	return n.proc.Pid
}

// Started receives a value every time the managed child (re)starts; the
// agent re-pushes the site table then, because the shared dicts are empty.
func (n *Nginx) Started() <-chan struct{} { return n.started }

// Run supervises the managed child until ctx is done. It waits for the
// first Reload before starting nginx (the agent tests the configuration
// first). In unmanaged mode it just blocks.
func (n *Nginx) Run(ctx context.Context) error {
	if !n.cfg.Managed {
		<-ctx.Done()
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	case <-n.kick:
	}
	backoff := time.Second
	for {
		startedAt := time.Now()
		err := n.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(startedAt) > time.Minute {
			backoff = time.Second
		}
		n.log.Error("nginx exited unexpectedly, restarting", "err", err, "backoff", backoff.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		case <-n.kick:
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (n *Nginx) runOnce(ctx context.Context) error {
	stale := slices.Clone(n.cfg.StaleSockets)
	for _, g := range n.cfg.StaleSocketGlobs {
		matches, _ := filepath.Glob(g)
		stale = append(stale, matches...)
	}
	for _, s := range stale {
		if err := os.Remove(s); err != nil && !errors.Is(err, os.ErrNotExist) {
			n.log.Warn("cannot remove stale socket", "path", s, "err", err)
		}
	}
	// The lines become node log entries through the sink, not through
	// the logger.
	lw := &lineLogger{log: n.log.With(nodelog.Skip), sink: n.cfg.LogSink, debugSink: n.cfg.DebugSink}
	cmd := exec.Command(n.cfg.Bin, n.args(n.cfg.Conf, "-g", "daemon off;")...)
	cmd.Stdout = lw
	cmd.Stderr = lw
	cmd.SysProcAttr = sysProcAttr()
	// A worker can inherit the logging pipe even after a master crash.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start nginx: %w", err)
	}
	n.mu.Lock()
	n.proc = cmd.Process
	n.mu.Unlock()
	n.log.Info("nginx started", "pid", cmd.Process.Pid, "conf", n.cfg.Conf, nodelog.EventKey, nodelog.EventEngineStarted)
	select {
	case n.started <- struct{}{}:
	default:
	}

	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if err != nil {
			// A failed master cannot reap the remaining workers. The process
			// group belongs only to this invocation (Setpgid).
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		done <- err
	}()
	defer func() {
		n.mu.Lock()
		n.proc = nil
		n.mu.Unlock()
		lw.flush()
	}()

	select {
	case err := <-done:
		if err == nil {
			err = errors.New("exited with status 0")
		}
		return err
	case <-ctx.Done():
		n.log.Info("stopping nginx gracefully", "pid", cmd.Process.Pid)
		_ = cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case <-done:
		case <-time.After(n.cfg.StopTimeout):
			n.log.Warn("nginx did not stop in time, killing", "pid", cmd.Process.Pid)
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
		return ctx.Err()
	}
}

// lineLogger forwards nginx's stderr (error_log stderr) line by line.
//
// ModSecurity logs every request it denies with the request line; under an
// attack that would flood the agent's log. Those lines are counted instead
// and summarized at most once a minute (the matched rules reach the console
// through the statistics).
type lineLogger struct {
	log *slog.Logger
	mu  sync.Mutex
	buf []byte

	// sink receives warnings and errors as node log entries. A message
	// is one write of nginx: lines of one Write call that do not start a
	// message (a Lua stack traceback) continue the one before.
	sink    func(nodelog.Entry)
	message []string
	// debugSink receives every message, of every level (the debug log
	// ring).
	debugSink func(nodelog.Entry)

	now          func() time.Time // for tests; nil = time.Now
	denied       int
	deniedSince  time.Time
	deniedLogged time.Time
}

// modsecDenied marks ModSecurity's log line of a denied request.
const modsecDenied = "ModSecurity: Access denied"

func (l *lineLogger) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.emit(string(l.buf[:i]))
		l.buf = l.buf[i+1:]
	}
	if len(l.buf) > 64<<10 {
		l.emit(string(l.buf))
		l.buf = nil
	}
	l.flushMessage()
	return len(p), nil
}

// flushMessage hands the message read so far to the sink.
func (l *lineLogger) flushMessage() {
	if len(l.message) == 0 {
		return
	}
	text := strings.Join(l.message, "\n")
	l.message = l.message[:0]
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	e, ok := nodelog.ParseNginxDebug(text, now)
	if !ok {
		return
	}
	if l.debugSink != nil {
		l.debugSink(e)
	}
	if l.sink != nil && (e.Level == nodelog.LevelWarn || e.Level == nodelog.LevelError) {
		l.sink(e)
	}
}

func (l *lineLogger) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.emit(string(l.buf))
		l.buf = nil
	}
	l.flushMessage()
	l.summarizeDenied(true)
}

// summarizeDenied logs the number of denied requests counted since the last
// summary, at most once a minute unless force is set.
func (l *lineLogger) summarizeDenied(force bool) {
	if l.denied == 0 {
		return
	}
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if !force && now.Sub(l.deniedLogged) < time.Minute {
		return
	}
	l.log.Info("ModSecurity denied requests (OWASP CRS)", "requests", l.denied,
		"since", l.deniedSince.UTC().Format(time.RFC3339))
	l.denied, l.deniedLogged = 0, now
}

func (l *lineLogger) emit(line string) {
	line = strings.TrimRight(line, "\r")
	if line == "" {
		return
	}
	if l.sink != nil || l.debugSink != nil {
		if nodelog.IsNginxLine(line) {
			l.flushMessage()
			l.message = append(l.message, line)
		} else if len(l.message) > 0 && len(l.message) < 64 {
			l.message = append(l.message, line)
		}
	}
	if strings.Contains(line, modsecDenied) {
		if l.denied == 0 {
			l.deniedSince = time.Now()
			if l.now != nil {
				l.deniedSince = l.now()
			}
		}
		l.denied++
		l.summarizeDenied(false)
		return
	}
	level := slog.LevelInfo
	switch {
	case strings.Contains(line, "[emerg]"), strings.Contains(line, "[alert]"), strings.Contains(line, "[crit]"), strings.Contains(line, "[error]"):
		level = slog.LevelError
	case strings.Contains(line, "[warn]"):
		level = slog.LevelWarn
	}
	l.log.Log(context.Background(), level, line)
}
