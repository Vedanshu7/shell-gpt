package ai

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/llmbridge/llms/anthropic"
	"github.com/Vedanshu7/llmbridge/llms/compatible"
	"github.com/Vedanshu7/llmbridge/llms/openai"
)

// NewProvider creates a llmbridge.Provider from the given config.
// providerName is one of: "openai", "anthropic", "ollama", "lmstudio",
// "groq", "together", or any OpenAI-compatible endpoint via "openai-compat".
// baseURL is only used for "openai-compat", "ollama", and "lmstudio".
func NewProvider(providerName, model, baseURL string) (llmbridge.Provider, error) {
	switch providerName {
	case "openai":
		key := os.Getenv("OPENAI_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("OPENAI_API_KEY is not set\n" +
				"  export OPENAI_API_KEY=sk-...  or add it to .env")
		}
		return openai.New(model, key), nil

	case "anthropic":
		key := os.Getenv("ANTHROPIC_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("ANTHROPIC_API_KEY is not set\n" +
				"  export ANTHROPIC_API_KEY=sk-ant-...  or add it to .env")
		}
		return anthropic.New(model, key), nil

	case "ollama":
		if baseURL != "" {
			return compatible.NewOllamaAt(baseURL, model), nil
		}
		return compatible.NewOllama(model), nil

	case "lmstudio":
		if baseURL != "" {
			return compatible.NewLMStudioAt(baseURL, model), nil
		}
		return compatible.NewLMStudio(model), nil

	case "groq":
		key := os.Getenv("GROQ_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("GROQ_API_KEY is not set")
		}
		return compatible.NewGroq(model, key), nil

	case "together":
		key := os.Getenv("TOGETHER_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("TOGETHER_API_KEY is not set")
		}
		return compatible.NewTogetherAI(model, key), nil

	case "openai-compat":
		if baseURL == "" {
			return nil, fmt.Errorf("-base-url is required for openai-compat provider")
		}
		key := os.Getenv("OPENAI_API_KEY") // optional for local endpoints
		return openai.NewCompatible("custom", baseURL, key, model), nil

	default:
		return nil, fmt.Errorf("unknown provider %q -- valid: openai, anthropic, ollama, lmstudio, groq, together, openai-compat", providerName)
	}
}

// NewProviderWithFallback returns a Router that tries the primary provider first
// and falls back to the secondary on transient errors.
func NewProviderWithFallback(primaryName, primaryModel, fallbackName, fallbackModel, baseURL string) (llmbridge.Provider, error) {
	primary, err := NewProvider(primaryName, primaryModel, baseURL)
	if err != nil {
		return nil, fmt.Errorf("primary: %w", err)
	}
	fallback, err := NewProvider(fallbackName, fallbackModel, "")
	if err != nil {
		return nil, fmt.Errorf("fallback: %w", err)
	}
	return llmbridge.NewRouter(
		[]llmbridge.Provider{primary, fallback},
		llmbridge.WithStrategy(llmbridge.PriorityOrder),
		llmbridge.WithRetryPolicy(llmbridge.DefaultRetryPolicy),
	), nil
}

// WithLogging wraps a provider with a stderr logging middleware that prints
// each request's model, latency, and token usage.
func WithLogging(p llmbridge.Provider) llmbridge.Provider {
	return llmbridge.Chain(p, func(ctx context.Context, req llmbridge.Request, next llmbridge.Handler) (*llmbridge.Response, error) {
		start := time.Now()
		resp, err := next(ctx, req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[llm] error after %dms: %v\n", time.Since(start).Milliseconds(), err)
			return resp, err
		}
		model := req.Model
		if model == "" {
			model = resp.Model
		}
		tokens := 0
		if resp.Usage != nil {
			tokens = resp.Usage.TotalTokens
		}
		fmt.Fprintf(os.Stderr, "[llm] %s  %dms  %d tokens\n", model, time.Since(start).Milliseconds(), tokens)
		return resp, nil
	})
}
