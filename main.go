package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"golang.org/x/crypto/ssh"
	flag "github.com/spf13/pflag"
)

type Event struct {
	Ref        string `json:"ref"`
	Repo struct {
		Name string `json:"full_name"`
	} `json:"repository"`
	Pusher struct {
		Name string `json:"name"`
	} `json:"pusher"`
}

func notify(m string) {
	client := http.Client{
		Timeout: 10 * time.Second,
	}

	req, _ := http.NewRequest(http.MethodPost, "http://torment-node:5030/cicd", strings.NewReader(m))
	client.Do(req)
}

func update() {
	exec.Command("cd /var/lib/gitHook")
	
	_, err := os.Stat("webhook-reciever")
	if errors.Is(err, os.ErrNotExist) {
		exec.Command("git clone https://github.com/spectrum36/webhook-reciever")
		exec.Command("cd webhook-reciever")
	} else {
		exec.Command("cd webhook-reciever")
		exec.Command("git pull")
	}

	exec.Command("CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC=aarch64-linux-gnu-gcc go build")

	exec.Command("mv gitHook /bin/gitHook")

	exec.Command("systemctl restart gitHook.service")
}

func sudoRun(client *ssh.Client, m string) (string, error){
	s, err := client.NewSession()
	if err != nil {
		return "error making ssh session", err
	}

	var stdout, stderr bytes.Buffer
	s.Stdout = &stdout
	s.Stderr = &stderr

	stdin, err := s.StdinPipe()
	if err != nil {
		return "error making stdin pipe", err
	}

	cmd := fmt.Sprintf("cd /etc/nixos && sudo -S -p \"\" %s", m)

	err = s.Start(cmd)
	if err != nil {
		return "error starting ssh connection", nil
	}

	_, err = fmt.Fprintln(stdin, string(os.Getenv("SUDO_PASS")))
	if err != nil {
		return "error entering sudo password", err
	}
	stdin.Close()

	if err := s.Wait(); err != nil {
		return "error executing command", nil
	}

	return "", nil
}

func onPush(l string) {
	f := os.Getenv("PRIV_KEY")

	key, _ := os.ReadFile(f)

	signer, err := ssh.ParsePrivateKey(key)

	if err != nil {
		notify("error parsing ssh private key")
		return
	}

	config := &ssh.ClientConfig{
		User:            "spec",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	client, err := ssh.Dial("tcp", l +":22", config)
	if err != nil {
		notify("error dialing ssh connection")
		return
	}

	m, err := sudoRun(client, "git fetch --all")
	if err != nil {
		notify(m)
		return
	}

	m, err = sudoRun(client, "git reset --hard origin/main")
	if err != nil {
		notify(m)
		return
	}
	
	m ,err = sudoRun(client, "nixos-rebuild switch --flake /etc/nixos#" + l)
	if err != nil {
		notify(m)
		return
	}

	client.Close()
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

func hookHandle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s := os.Getenv("HOOK_KEY")

	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	if !verifySig(s, r.Header.Get("X-Hub-Signature-256"), b) {
		http.Error(w, "*LOUD INCORRECT BUZZER*", http.StatusUnauthorized)
		fmt.Println("failed key check")
		return
	}

	var g Event
	err = json.Unmarshal(b, &g)

	e := r.Header.Get("X-GitHub-Event")

	if e == "ping" {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("pong"))

		fmt.Println("pong")
	} else if e == "push" {

		w.WriteHeader(http.StatusAccepted)

		fmt.Println("got git push notification")
		fmt.Println(g)
		if g.Repo.Name == "spectrum36/nix-servers" {	
			l := []string{"torment-node", "nix-node"}
			for i := range(l) {
				go onPush(l[i])
			} 
		} else if g.Repo.Name == "spectrum36/webhook-reciever" {
			update()
		}
	
		w.WriteHeader(http.StatusAccepted)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}

func main() {
	c := flag.String("config", ".env", "location of evironment file")

	err := godotenv.Load(*c)
	if err != nil {
		panic(err)
	}

	http.HandleFunc("/", hookHandle)

	log.Fatal(http.ListenAndServe(":"+string(os.Getenv("PORT")), nil))
}
