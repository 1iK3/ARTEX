package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultReadyTimeout = 120 * time.Second
	defaultRunTimeout   = 300 * time.Second
	defaultSinkPort     = 9394
)

// dockerRunner is the narrow docker surface the daemon needs. The real
// implementation shells out to the docker CLI with argv arrays (no shell
// strings, matching the protocol invariant).
type dockerRunner interface {
	run(ctx context.Context, args ...string) (string, error)
}

type execDocker struct{}

func (execDocker) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("docker %s: %s", strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(out.String()), nil
}

// imageDigest resolves the local image id (sha256:...) — docker refuses to
// pull for this run (--pull=never), so the digest proves the exact image.
func imageDigest(ctx context.Context, d dockerRunner, name string) (string, error) {
	out, err := d.run(ctx, "image", "inspect", "--format", "{{.Id}}", name)
	if err != nil {
		return "", fmt.Errorf("inspect image %q: %w", name, err)
	}
	return strings.TrimPrefix(out, "sha256:"), nil
}

// networkCreate makes a dedicated bridge for the run.
func networkCreate(ctx context.Context, d dockerRunner, name string) (string, error) {
	out, err := d.run(ctx, "network", "create", "--driver", "bridge", name)
	if err != nil {
		return "", err
	}
	return out, nil // returns the id
}

func networkRemove(ctx context.Context, d dockerRunner, name string) error {
	_, err := d.run(ctx, "network", "rm", name)
	return err
}

func containerCreateStart(ctx context.Context, d dockerRunner, spec *containerSpec) (string, error) {
	return d.run(ctx, containerRunArgs(spec)...)
}

// containerRunArgs builds the docker run argv for a sandboxed app container.
// When spec.EntryPoint is set the image entrypoint is skipped entirely: the
// app runs as a plain process (the kali runtime image's start script must not
// run inside the verification sandbox). ReadOnly containers get a default
// small /tmp tmpfs; extra tmpfs mounts (spec.Tmpfs) are appended verbatim.
// Sidecar services (MySQL etc.) set ReadOnly=false and keep their own
// entrypoint; they are trusted images on the isolated bridge.
func containerRunArgs(spec *containerSpec) []string {
	args := []string{"run", "-d", "--name", spec.Name, "--network", spec.Network,
		"--pull=never",
		"--memory", fmt.Sprintf("%dm", spec.MemoryMB),
		"--cpus", fmt.Sprintf("%g", spec.CPUs),
	}
	if spec.ReadOnly {
		// 512m: WAR/webapp unpack (Jetty WebInfConfiguration, Tomcat work) and
		// HSQLDB file databases routinely exceed the old 64m default.
		args = append(args, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m")
	}
	for _, t := range spec.Tmpfs {
		args = append(args, "--tmpfs", t)
	}
	if spec.User != "" {
		args = append(args, "--user", spec.User)
	}
	if spec.CapDropAll {
		args = append(args, "--cap-drop=ALL")
	}
	args = append(args,
		"--security-opt", "no-new-privileges",
	)
	if spec.EntryPoint != "" {
		args = append(args, "--entrypoint", spec.EntryPoint)
	}
	for _, v := range spec.MountsRO {
		args = append(args, "-v", v)
	}
	for _, v := range spec.MountsRW {
		args = append(args, "-v", v)
	}
	for k, val := range spec.Env {
		args = append(args, "-e", k+"="+val)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	return args
}

func containerIP(ctx context.Context, d dockerRunner, id string) (string, error) {
	out, err := d.run(ctx, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", id)
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", fmt.Errorf("container %s has no bridge IP", id)
	}
	return out, nil
}

func containerLogTail(ctx context.Context, d dockerRunner, id string, bytes int) (string, error) {
	out, err := d.run(ctx, "logs", "--tail", fmt.Sprintf("%d", bytes/256+8), id)
	if err != nil && out == "" {
		return "", err
	}
	if len(out) > bytes {
		out = out[len(out)-bytes:]
	}
	return out, nil
}

func containerRemoveForce(ctx context.Context, d dockerRunner, id string) error {
	_, err := d.run(ctx, "rm", "-f", id)
	return err
}

// bridgeGatewayIP is the host-side address of the bridge (containers reach
// the host egress sink through it after DNAT).
func bridgeGatewayIP(ctx context.Context, d dockerRunner, netID string) (string, error) {
	out, err := d.run(ctx, "network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", netID)
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", fmt.Errorf("network %s has no gateway", netID)
	}
	return out, nil
}
