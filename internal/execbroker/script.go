// SPDX-License-Identifier: AGPL-3.0-only

package execbroker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/heliopsy/scrim/internal/agenttools"
)

// shebangMax is how much of a file the kernel reads for its #! line
// (BINPRM_BUF_SIZE). A longer line is refused rather than cut.
const shebangMax = 256

// program is what the broker executes for a command: the program itself,
// or for a script the interpreter its #! line names, with the script as
// its first argument, the way the kernel would start it.
type program struct {
	// path is the file executed.
	path string
	// argv0 is the program's argv[0].
	argv0 string
	// lead are the arguments before the agent's: the #! line's argument
	// and the script. They hold no value.
	lead []string
	// interpreter is set for a script: the interpreter that runs it.
	interpreter string
}

// scriptRefusal is why a script is not run. transform is set when its
// interpreter is a program the broker never runs.
type scriptRefusal struct {
	code      agenttools.Code
	transform string
	msg       string
}

func (r *scriptRefusal) Error() string { return r.msg }

func refuseScript(code agenttools.Code, format string, args ...any) *scriptRefusal {
	return &scriptRefusal{code: code, msg: fmt.Sprintf(format, args...)}
}

// resolveProgram decides what runs for path. A program that does not start
// with #! runs as itself, as before. A script is never handed to the kernel
// to start: the broker reads its #! line once, checks the interpreter
// against the same refusals as a command the agent names (a script run by
// python3 is python3 running code), against the entry's interpreter, and
// then executes that interpreter with the script's path, so the
// interpreter that runs is the one it checked. The script, the interpreter
// and every directory above them must be owned by root or scrim's user and
// writable by nobody else ([trustedPath]), so neither can be swapped
// between the check and the start.
func resolveProgram(cmd *Command, name, path, search string) (program, *scriptRefusal) {
	native := program{path: path, argv0: filepath.Base(path)}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return program{}, refuseScript(agenttools.CodeNotFound, "%s (%s) does not exist", name, path)
	}
	head, f, err := readHead(real)
	if err != nil {
		return program{}, refuseScript(agenttools.CodeUnavailable, "%s (%s) cannot be read to check what it runs", name, path)
	}
	defer func() { _ = f.Close() }()
	if !bytes.HasPrefix(head, []byte("#!")) {
		if cmd != nil && cmd.Interpreter != "" {
			return program{}, refuseScript(agenttools.CodeDenied,
				"%s is not a script, but exec.commands.%s.interpreter is set; remove it or point path at the script", path, name)
		}
		return native, nil
	}
	interp, arg, r := parseShebang(head, path)
	if r != nil {
		return program{}, r
	}
	argv0, lead := interp, []string{real}
	if filepath.Base(interp) == "env" {
		// env only finds the program in PATH: the broker does that itself
		// in exec.path, the PATH the command gets, and never runs env.
		if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "= \t/") {
			return program{}, refuseScript(agenttools.CodeDenied,
				"%s starts with #!%s %s: env with options, assignments, a path or more than one word is refused; name the interpreter by absolute path", path, interp, arg)
		}
		found := lookPath(arg, search)
		if found == "" {
			return program{}, refuseScript(agenttools.CodeNotFound, "the interpreter %s of %s is not in exec.path", arg, path)
		}
		interp, argv0 = found, arg
	} else if arg != "" {
		lead = []string{arg, real}
	}
	if t := transformOf(filepath.Base(argv0), interp); t != "" && (cmd == nil || t != "interpreter") {
		return program{}, &scriptRefusal{code: agenttools.CodeDenied, transform: t,
			msg: fmt.Sprintf("%s is a script run by %s, which is never run by the exec broker: it can print or transform a secret (%s)", name, interp, t)}
	}
	ireal, err := filepath.EvalSymlinks(interp)
	if err != nil {
		return program{}, refuseScript(agenttools.CodeNotFound, "the interpreter %s of %s does not exist", interp, path)
	}
	if _, ok := builtinTools[filepath.Base(ireal)]; ok {
		return program{}, refuseScript(agenttools.CodeDenied, "%s is a script run by %s, which the broker only runs directly", name, interp)
	}
	if cmd != nil {
		if cmd.Interpreter == "" {
			return program{}, refuseScript(agenttools.CodeDenied,
				"%s is a script run by %s; set exec.commands.%s.interpreter to %s to allow it", path, interp, name, interp)
		}
		want, err := filepath.EvalSymlinks(cmd.Interpreter)
		if err != nil || want != ireal {
			return program{}, refuseScript(agenttools.CodeDenied,
				"%s is a script run by %s, but exec.commands.%s.interpreter allows %s", path, interp, name, cmd.Interpreter)
		}
	}
	ihead, g, err := readHead(ireal)
	if err != nil {
		return program{}, refuseScript(agenttools.CodeUnavailable, "the interpreter %s of %s cannot be read", interp, path)
	}
	_ = g.Close()
	if bytes.HasPrefix(ihead, []byte("#!")) {
		return program{}, refuseScript(agenttools.CodeDenied, "the interpreter %s of %s is itself a script", interp, path)
	}
	for _, p := range []string{real, interp, ireal} {
		if err := trustedPath(p); err != nil {
			return program{}, refuseScript(agenttools.CodeDenied, "%s is a script, and %v", path, err)
		}
	}
	// The script that was read is the one at the checked path.
	opened, err1 := f.Stat()
	now, err2 := os.Lstat(real)
	if err1 != nil || err2 != nil || !os.SameFile(opened, now) {
		return program{}, refuseScript(agenttools.CodeDenied, "%s changed while it was checked", path)
	}
	return program{path: interp, argv0: argv0, lead: lead, interpreter: interp}, nil
}

// readHead opens a regular file without following a link or blocking on a
// pipe and reads the start of it. The caller closes the file.
func readHead(path string) ([]byte, *os.File, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	buf := make([]byte, shebangMax)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		_ = f.Close()
		return nil, nil, err
	}
	return buf[:n], f, nil
}

// parseShebang splits a #! line as Linux does: the interpreter is the first
// word, everything after it (trimmed) is one argument.
func parseShebang(head []byte, path string) (string, string, *scriptRefusal) {
	end := bytes.IndexByte(head, '\n')
	if end < 0 {
		return "", "", refuseScript(agenttools.CodeDenied, "the #! line of %s is longer than %d bytes", path, shebangMax-1)
	}
	line := strings.Trim(string(head[2:end]), " \t")
	interp, arg := line, ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		interp, arg = line[:i], strings.Trim(line[i:], " \t")
	}
	switch {
	case interp == "":
		return "", "", refuseScript(agenttools.CodeDenied, "the #! line of %s names no interpreter", path)
	case !filepath.IsAbs(interp) || filepath.Clean(interp) != interp:
		return "", "", refuseScript(agenttools.CodeDenied, "the #! line of %s names %q, not an absolute, clean path", path, interp)
	}
	return interp, arg, nil
}
