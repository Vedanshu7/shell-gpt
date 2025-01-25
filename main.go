package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type OpenAIRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Store    bool      `json:"store"`
}

type OpenAIResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

func getOSSpecificCommands(task string) ([]string, error) {
	prompt := fmt.Sprintf(`OS: %s
Task: %s
Return ONLY raw commands without any explanation, numbering, or formatting.
Example format:
pip install package1
pip install package2`, runtime.GOOS, task)

	request := OpenAIRequest{
		Model:    "gpt-4o-mini",
		Store:    true,
		Messages: []Message{{Role: "user", Content: prompt}},
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer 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")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := ioutil.ReadAll(resp.Body)
	var aiResp OpenAIResponse
	if err := json.Unmarshal(body, &aiResp); err != nil {
		return nil, err
	}

	// Clean and filter commands
	var commands []string
	for _, line := range strings.Split(aiResp.Choices[0].Message.Content, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "```") {
			commands = append(commands, line)
		}
	}

	return commands, nil
}

func executeCommand(cmd string) error {
	fmt.Printf("$ %s\n", cmd)
	command := exec.Command("powershell", "-Command", cmd)
	if runtime.GOOS != "windows" {
		command = exec.Command("bash", "-c", cmd)
	}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	return command.Run()
}

func main() {
	task := "install package"
	if len(os.Args) > 1 {
		task = strings.Join(os.Args[1:], " ")
	}

	commands, err := getOSSpecificCommands(task)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}

	fmt.Println("\nCommands:")
	for _, cmd := range commands {
		fmt.Printf("$ %s\n", cmd)
	}

	fmt.Print("\nExecute? (y/n): ")
	var proceed string
	fmt.Scanln(&proceed)

	if strings.ToLower(proceed) == "y" {
		for _, cmd := range commands {
			if err := executeCommand(cmd); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		}
	}
}
