// Command tarra-link is the desktop connector of Tarrasmart AI Code: it pairs the computer
// with the user's phone, hosts sessions in tmux or a PTY and answers agent hooks. Source available under FSL-1.1-ALv2
// from release 1.0.4; releases up to 1.0.3 stay Apache-2.0.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tarrasmart/tarra-link/internal/app"
	"github.com/tarrasmart/tarra-link/internal/buildinfo"
	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/service"
	"github.com/tarrasmart/tarra-link/internal/signin"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

const usage = `usage: tarra-link <command>

  pair [--code CODE] [--no-browser]   pair this computer with your phone
  run                                 hold Link and host sessions (foreground)
  service install|remove|status       start tarra-link with this computer
  status                              paired or not, Link state, versions
  devices                             the verified device list
  send <path> --to <device>           send a file or folder to a paired device (tarra-link run must be running)
  hook <agent> <event> [wait|guard]   the hook helper agents call
  uninstall                           remove the service, this computer and its keys
  version                             print the version
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return app.ExitUsage
	}
	dir, err := store.DefaultDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return app.ExitError
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	a := &app.App{
		Store: &store.Store{Dir: dir, Keyring: store.OSKeyring{}},
		In:    os.Stdin, Out: os.Stdout, Err: os.Stderr,
		Clock:   func() int64 { return time.Now().UnixMilli() },
		Dialer:  transport.WSDialer{UserAgent: buildinfo.UserAgent()},
		Peers:   transport.NewPionPeer,
		Backend: host.NewBackend(),
		HTTP:    httpClient,
		Timing:  transport.DefaultTiming,
		APIBase: buildinfo.APIBase,
		// The macOS launch agent sets it: see app.Run.
		Supervisor: os.Getenv(service.SupervisorEnv),
		NewPlane: func(base string, id *store.Identity) app.Plane {
			c := plane.New(base, buildinfo.UserAgent())
			c.DeviceID, c.Identity = id.ID(), id.Key()
			return c
		},
		SignIn: func(ctx context.Context, browser bool) (string, error) {
			cfg := &signin.Config{
				ClientID: buildinfo.GoogleClientID, ClientSecret: buildinfo.GoogleClientSecret, FirebaseKey: buildinfo.FirebaseAPIKey,
				DeviceClientID: buildinfo.GoogleDeviceClientID, DeviceClientSecret: buildinfo.GoogleDeviceClientSecret,
				HTTP: httpClient, Print: func(f string, v ...any) { fmt.Fprintf(os.Stderr, f, v...) },
			}
			return cfg.FirebaseToken(ctx, browser && signin.HasBrowser())
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "pair":
		fs := flag.NewFlagSet("pair", flag.ContinueOnError)
		code := fs.String("code", "", "the 16-character code shown on your phone")
		noBrowser := fs.Bool("no-browser", false, "finish the sign-in on another device")
		if fs.Parse(args[1:]) != nil {
			return app.ExitUsage
		}
		return a.Pair(ctx, *code, !*noBrowser)
	case "run":
		return a.Run(ctx)
	case "service":
		if len(args) != 2 {
			fmt.Fprint(os.Stderr, usage)
			return app.ExitUsage
		}
		return a.Service(args[1])
	case "status":
		return a.Status()
	case "devices":
		return a.Devices()
	case "send":
		path, to, ok := sendArgs(args[1:])
		if !ok {
			fmt.Fprint(os.Stderr, usage)
			return app.ExitUsage
		}
		return a.Send(ctx, path, to)
	case "hook":
		return a.Hook(args[1:])
	case "uninstall":
		return a.Uninstall(ctx)
	case "version", "--version", "-v":
		return a.Version()
	}
	fmt.Fprint(os.Stderr, usage)
	return app.ExitUsage
}

// sendArgs reads `<path> --to <device>` in either order.
func sendArgs(args []string) (path, to string, ok bool) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--to" && i+1 < len(args):
			to = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--to="):
			to = strings.TrimPrefix(args[i], "--to=")
		case path == "":
			path = args[i]
		default:
			return "", "", false
		}
	}
	return path, to, path != "" && to != ""
}
