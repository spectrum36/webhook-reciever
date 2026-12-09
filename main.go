package main

import (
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
	cmd := exec.Command("cd", "/var/lib/gitHook")
	
	out, err := cmd.Output()
	fmt.Println(out, err)
	cmd = exec.Command("touch", "balls")

	out, err := cmd.Output()
	fmt.Println(out, err)
	
	_, err := os.Stat("/var/lib/gitHook/webhook-reciever")
	if errors.Is(err, os.ErrNotExist) {
		cmd = exec.Command("git", "clone", "https://github.com/spectrum36/webhook-reciever")

		out, err := cmd.Output()
		fmt.Println(out, err)
		cmd = exec.Command("cd", "webhook-reciever")

		out, err := cmd.Output()
		fmt.Println(out, err)
	} else {
		cmd = exec.Command("cd", "webhook-reciever")
		out, err := cmd.Output()
		fmt.Println(out, err)
		cmd = exec.Command("git", "pull")
		out, err := cmd.Output()
		fmt.Println(out, err)
	}

	cmd = exec.Command("CGO_ENABLED=1", "GOOS=linux", "GOARCH=arm64", "CC=aarch64-linux-gnu-gcc", "go", "build")
	out, err := cmd.Output()
	fmt.Println(out, err)

	cmd = exec.Command("mv", "gitHook", "/bin/gitHook")
	out, err := cmd.Output()
	fmt.Println(out, err)

	cmd = exec.Command("systemctl", "restart", "gitHook.service")
	out, err := cmd.Output()
	fmt.Println(out, err)
}

func sudoRun(client *ssh.Client, m string) (string, error){
	s, err := client.NewSession()
	if err != nil {
		return "error making ssh session", err
	}

	cmd := fmt.Sprintf("cd /etc/nixos && sudo -S -p \"\" %s", m)

	err = s.Start(cmd)
	if err != nil {
		return fmt.Sprintf("error starting ssh connection, command: %s", cmd), nil
	}

	if err := s.Wait(); err != nil {
		return fmt.Sprintf("error executing command: %s", cmd), nil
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
		notify(fmt.Sprintf("error dialing ssh connection to: %s", l))
		return
	}

	m, err := sudoRun(client, "git fetch --all")
	if err != nil || m != "" {
		notify(fmt.Sprintf("%s, on:%s", m, l))
		return
	}

	m, err = sudoRun(client, "git reset --hard origin/main")
	if err != nil || m != "" {
		notify(fmt.Sprintf("%s, on:%s", m, l))
		return
	}
	
	m ,err = sudoRun(client, "nixos-rebuild switch --flake /etc/nixos#" + l)
	if err != nil || m != ""{
		notify(fmt.Sprintf("%s, on:%s", m, l))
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
		if g.Repo.Name == "spectrum36/nix-server" {
			fmt.Println("triggered nix update")
			l := []string{"torment-node", "nix-node"}
			for i := range(l) {
				go onPush(l[i])
			} 
		} else if g.Repo.Name == "spectrum36/webhook-reciever" {
			fmt.Println("triggered self update")
			update()
		}
	} else {
		w.WriteHeader(http.StatusOK)
	}
}

func main() {
	c := flag.String("config", ".env", "location of evironment file")

	flag.Parse()

	err := godotenv.Load(*c)
	if err != nil {
		panic(err)
	}

	http.HandleFunc("/", hookHandle)

	log.Fatal(http.ListenAndServe(":"+string(os.Getenv("PORT")), nil))
}
