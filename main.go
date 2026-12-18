package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cloudflare/tableflip"
	yaml "github.com/goccy/go-yaml"
	goph "github.com/melbahja/goph/v2"
	flag "github.com/spf13/pflag"
)

type Config struct {
	Wg       *sync.WaitGroup
	AlertUrl string            `yaml:"alertUrl"`
	PrivKey  string            `yaml:"privKey"`
	Hook     string            `yaml:"hookKey"`
	Port     int               `yaml:"port"`
	Node     []Node            `yaml:"nodes"`
	Flakes   map[string]string `yaml:"flakes"`
}

type Node struct {
	Ip    string `yaml:"ip"`
	Flake string `yaml:"flake"`
	Run   chan struct{}
}

type Event struct {
	Ref  string `json:"ref"`
	Repo struct {
		Name string `json:"full_name"`
	} `json:"repository"`
	Pusher struct {
		Name string `json:"name"`
	} `json:"pusher"`
}

func notify(m string, c Config) {
	client := http.Client{
		Timeout: 10 * time.Second,
	}

	req, _ := http.NewRequest(http.MethodPost, c.AlertUrl, strings.NewReader(m))
	client.Do(req)
}

func run(c *goph.Client, cmd string) error {
	_, err := c.Run(cmd)
	if err != nil {
		return err
	}

	return nil
}

func onPush(ip string, f string, cfg Config) {
	defer cfg.Wg.Done()
	c, err := goph.New("spec", ip, goph.WithKeyFile(cfg.PrivKey, ""))
	if err != nil {
		notify(fmt.Sprintf("error opening ssh connection on: %s, flake: %s", ip, f), cfg)
		return
	}

	defer c.Close()

	cmds := []string{"sudo nix flake update --flake /etc/nixos --option tarball-ttl 0","sudo git -C /etc/nixos add .", "sudo git -C /etc/nixos commit -m 'automated update'", "sudo nixos-rebuild switch"}


	for _, cmd := range cmds {
		err := run(c, cmd)
		if err != nil {
			notify(fmt.Sprintf("error running command: \"%s\" on: %s", cmd, ip), cfg)
			return
		}
	}

	fmt.Printf("finished flake: %s on: %s\n", f, ip)
}

func nixWorker(n Node, c Config) {
	for range n.Run {
		onPush(n.Ip, n.Flake, c)
	}
}

func update() {
	_, err := os.Stat("/var/lib/gitHook/webhook-reciever")
	if errors.Is(err, os.ErrNotExist) {
		cmd := exec.Command("git", "clone", "https://github.com/spectrum36/webhook-reciever")
		cmd.Dir = "/var/lib/gitHook"
		_, err = cmd.Output()
	} else {
		cmd := exec.Command("git", "pull")
		cmd.Dir = "/var/lib/gitHook/webhook-reciever"
		_, err = cmd.Output()
	}
	os.Setenv("CGO_ENABLED", "1")
	os.Setenv("GOOS", "linux")
	os.Setenv("GOARCH", "arm64")
	os.Setenv("CC", "aarch64-linux-gnu-gcc")
	cmd := exec.Command("go", "build")
	cmd.Dir = "/var/lib/gitHook/webhook-reciever"
	_, err = cmd.Output()

	cmd = exec.Command("mv", "gitHook", "/bin/gitHook")
	cmd.Dir = "/var/lib/gitHook/webhook-reciever"
	_, err = cmd.Output()

	fmt.Println("finished self update, restarting service")
	cmd = exec.Command("systemctl", "reload", "gitHook.service")
	_, err = cmd.Output()
}

func flakeUpdate(f string, c Config) {
	defer c.Wg.Done()
	_, err := os.Stat("/var/lib/gitHook/monorepo")
	if errors.Is(err, os.ErrNotExist) {
		cmd := exec.Command("git", "clone", "https://github.com/spectrum36/nix-server")
		cmd.Dir = "/var/lib/gitHook"
		_, err = cmd.Output()
	} else {
		cmd := exec.Command("git", "pull")
		cmd.Dir = "/var/lib/gitHook/nix-server"
		_, err = cmd.Output()
	}
	cmd := exec.Command("nix", "flake", "update", f)
	cmd.Dir = "/var/lib/gitHook/nix-server"
	_, err = cmd.Output()

	cmd = exec.Command("git", "add", ".")
	cmd.Dir = "/var/lib/gitHook/nix-server"
	err = cmd.Run()
	if err != nil {
		fmt.Println(err)
	}

	cmd = exec.Command("git", "commit", "-m", fmt.Sprintf("automated ci/cd update of flake: %s", f))
	cmd.Dir = "/var/lib/gitHook/nix-server"
	err = cmd.Run()
	if err != nil {
		fmt.Println(err)
	}

	cmd = exec.Command("git", "push", "-u", "origin", "main")
	cmd.Dir = "/var/lib/gitHook/nix-server"
	err = cmd.Run()
	if err != nil {
		fmt.Println(err)
	}

}

func verifySig(s string, h string, b []byte) bool {
	if !strings.HasPrefix(h, "sha256=") {
		fmt.Println("incorrect prefix")
		return false
	}
	sigHex := strings.TrimPrefix(h, "sha256=")
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		fmt.Print("error making bytes")
		return false
	}

	mac := hmac.New(sha256.New, []byte(s))
	mac.Write(b)
	eMac := mac.Sum(nil)

	return hmac.Equal(sigBytes, eMac)
}

func (c Config) hookHandle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	if !verifySig(c.Hook, r.Header.Get("X-Hub-Signature-256"), b) {
		http.Error(w, "*LOUD INCORRECT BUZZER*", http.StatusUnauthorized)
		fmt.Println("failed key check")
		return
	}

	var g Event
	err = json.Unmarshal(b, &g)

	switch e := r.Header.Get("X-GitHub-Event"); e {
	case "ping":
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("pong"))

		fmt.Println("pong")
	case "push":
		rc := http.NewResponseController(w)
		w.WriteHeader(http.StatusAccepted)
		rc.Flush()

		switch r := g.Repo.Name; r {
		case "spectrum36/nix-server":
			fmt.Println("triggered nix update")
			for i := range c.Node {
				c.Wg.Add(1)
				select {
				case c.Node[i].Run <- struct{}{}:
				default:
					c.Wg.Done()
				}
			}
		case "spectrum36/webhook-reciever":
			fmt.Println("triggered self update")
			update()
		default:
			_, repo, _ := strings.Cut(r, "/")
			fmt.Printf("triggered flake update for repo: %s\n", repo)
			c.Wg.Add(1)
			go flakeUpdate(c.Flakes[repo], c)
		}
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func main() {
	l := flag.String("config", "config.yaml", "location of evironment file")

	p := flag.String("pid", "gitHook.pid", "location of pid file")

	flag.Parse()

	u, err := tableflip.New(tableflip.Options{PIDFile: *p})
	if err != nil {
		panic(err)
	}
	defer u.Stop()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGHUP)
		for range sig {
			u.Upgrade()
		}
	}()

	var c Config
	f, err := os.ReadFile(*l)
	if err != nil {
		panic(err)
	}
	err = yaml.Unmarshal(f, &c)
	if err != nil {
		panic(err)
	}

	c.Wg = &sync.WaitGroup{}

	for i := range c.Node {
		c.Node[i].Run = make(chan struct{}, 1)
		go nixWorker(c.Node[i], c)
	}

	s, err := u.Listen("tcp", fmt.Sprintf("localhost:%d", c.Port))
	if err != nil {
		panic(err)
	}
	defer s.Close()

	mux := http.NewServeMux()

	mux.HandleFunc("/", c.hookHandle)

	fmt.Println(c.Flakes)

	fmt.Println("started ci/cd server")
	srv := &http.Server{Handler: mux}

	go srv.Serve(s)

	if err := u.Ready(); err != nil {
		panic(err)
	}

	<-u.Exit()

	srv.Shutdown(context.Background())

	c.Wg.Wait()

	fmt.Println("gracefully shut down ci/cd server")
}
