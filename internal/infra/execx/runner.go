package execx

import (
	"bytes"
	"context"
	"errors"
	"os/exec"

	"github.com/desonglll/ipa-signer/internal/domain"
)

// OSRunner executes external commands via os/exec with context cancellation support.
type OSRunner struct{}

func New() *OSRunner {
	return &OSRunner{}
}

func (r *OSRunner) Run(ctx context.Context, dir string, name string, args ...string) (domain.ExecResult, error) {
	return r.RunWithStdin(ctx, dir, nil, name, args...)
}

func (r *OSRunner) RunWithStdin(ctx context.Context, dir string, stdin []byte, name string, args ...string) (domain.ExecResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := domain.ExecResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}
	return res, nil
}

func (r *OSRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}
