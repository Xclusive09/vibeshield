# Vibeshield Configuration Guide

Vibeshield supports multiple LLM providers for flexible security scanning. You can configure your preferred provider and API keys through an interactive setup, configuration files, or environment variables.

## Quick Start

### Interactive Setup (Recommended)

Run the interactive configuration wizard:

```bash
vibeshield init
```

This will guide you through:
1. Selecting your LLM provider (OpenAI, Anthropic, Google Gemini, or Ollama)
2. Entering your API key (masked for security)
3. Choosing your default model
4. Setting concurrency preferences

Your configuration will be saved to `~/.config/vibeshield/config.json`.

## Supported Providers

### OpenAI
- **Models**: gpt-4o-mini, gpt-4o, gpt-4-turbo, gpt-3.5-turbo
- **API Key**: Obtain from [platform.openai.com](https://platform.openai.com)
- **Environment Variable**: `OPENAI_API_KEY`

### Anthropic (Claude)
- **Models**: claude-3-5-sonnet-20241022, claude-3-opus-20250219, claude-3-haiku-20240307
- **API Key**: Obtain from [console.anthropic.com](https://console.anthropic.com)
- **Environment Variable**: `ANTHROPIC_API_KEY`

### Google Gemini
- **Models**: gemini-1.5-pro, gemini-2.0-flash, gemini-1.5-flash
- **API Key**: Obtain from [ai.google.dev](https://ai.google.dev)
- **Environment Variable**: `GEMINI_API_KEY`

### Ollama (Local LLM)
- **Models**: deepseek-coder, llama2, mistral, neural-chat
- **Setup**: Requires Ollama running locally (http://localhost:11434)
- **No API key required**
- **Environment Variable**: `OLLAMA_HOST` (optional, defaults to http://localhost:11434)

## Configuration Precedence

Vibeshield checks for configuration in this order:

1. **CLI flags** (highest priority)
   ```bash
   vibeshield process --provider openai --api-key sk-xxx --model gpt-4o-mini
   ```

2. **Configuration file** at `~/.config/vibeshield/config.json`
   ```json
   {
     "provider": "openai",
     "apiKey": "sk-xxx",
     "model": "gpt-4o-mini",
     "concurrency": 5
   }
   ```

3. **Environment variables**
   ```bash
   export OPENAI_API_KEY=sk-xxx
   export VIBESHIELD_MODEL=gpt-4o-mini
   vibeshield process
   ```

4. **Default values** (lowest priority)
   - Provider: gemini
   - Model: gemini-1.5-pro (per provider)
   - Concurrency: 5

## Configuration File Format

The configuration file is stored at `~/.config/vibeshield/config.json`:

```json
{
  "provider": "openai",
  "apiKey": "sk-your-key-here",
  "model": "gpt-4o-mini",
  "triageModel": "gpt-4o-mini",
  "concurrency": 5,
  "baseUrl": "http://localhost:11434/v1"
}
```

### Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| provider | string | Yes | One of: openai, anthropic, gemini, ollama |
| apiKey | string | No | API key for the provider (not needed for Ollama) |
| model | string | Yes | Model to use for investigation |
| triageModel | string | No | Model to use for triage (defaults per provider) |
| concurrency | number | No | Max parallel API requests (1-10, default: 5) |
| baseUrl | string | No | Custom endpoint for Ollama or compatible services |

## Environment Variables

All environment variables are optional if configured via `vibeshield init` or config file:

```bash
# Provider-specific API keys
export OPENAI_API_KEY=sk-xxx
export ANTHROPIC_API_KEY=claude-xxx
export GEMINI_API_KEY=xxx

# Global settings
export VIBESHIELD_MODEL=gpt-4o-mini
export VIBESHIELD_TRIAGE_MODEL=gpt-4o-mini
export VIBESHIELD_CONCURRENCY=5

# For Ollama
export OLLAMA_HOST=http://localhost:11434
export VIBESHIELD_BASE_URL=http://localhost:11434
```

## Usage Examples

### Using OpenAI
```bash
# Interactive setup
vibeshield init
# Select: OpenAI
# Enter API key when prompted

# Or set via environment
export OPENAI_API_KEY=sk-xxx
vibeshield scan ./src
vibeshield process ./src
```

### Using Anthropic
```bash
# Via CLI flags
vibeshield process --provider anthropic --api-key claude-xxx --model claude-3-5-sonnet-20241022

# Or configure once
vibeshield init
# Select: Anthropic Claude
```

### Using Local Ollama
```bash
# Start Ollama (in separate terminal)
ollama serve

# Configure Vibeshield
vibeshield init
# Select: Ollama
# Enter: http://localhost:11434

# Run scanning
vibeshield scan ./src
vibeshield process ./src
```

### Override Configuration at Runtime
```bash
# Use different model for a single run
vibeshield process --provider gemini --model gemini-2.0-flash

# Use different API key
vibeshield process --api-key sk-different-key

# Adjust concurrency
vibeshield process --concurrency 10
```

## Pipeline with Multi-Provider Support

Run the complete security scanning pipeline:

```bash
# 1. Scan for vulnerabilities
vibeshield scan ./src

# 2. Investigate candidates with AI
vibeshield process ./src --provider openai --model gpt-4o

# 3. Classify by severity (uses triage model)
vibeshield triage ./src

# 4. Double-check for false positives
vibeshield revalidate ./src

# 5. Generate reports
vibeshield report ./src
```

## Troubleshooting

### "No API key found for provider"
- Run `vibeshield init` to configure your API key
- Or set the appropriate environment variable (OPENAI_API_KEY, ANTHROPIC_API_KEY, etc.)
- Or provide `--api-key` flag at runtime

### "Failed to connect to Ollama"
- Ensure Ollama is running: `ollama serve`
- Check the base URL: default is `http://localhost:11434`
- Use `--base-url` flag to override: `vibeshield process --base-url http://custom:11434`

### Model not available
- Check provider documentation for available models
- Use `--model` flag to select a valid model for your provider
- Ensure your API key has access to the selected model

### Rate limiting
- Reduce concurrency: `vibeshield process --concurrency 2`
- Add delays between requests (manual workaround)
- Check provider's rate limit documentation

## Security Notes

- API keys are stored in `~/.config/vibeshield/config.json` with readable permissions
- Consider using environment variables for sensitive deployments
- Never commit config file with API keys to version control
- Rotate API keys regularly
- Use read-only API keys when possible (if provider supports them)

## Advanced Configuration

### Custom API Endpoints
For self-hosted or alternative implementations:

```bash
# Using custom OpenAI-compatible endpoint
vibeshield process \
  --provider openai \
  --api-key your-key \
  --base-url https://custom-api.example.com/v1

# Using Ollama-compatible endpoint
vibeshield process \
  --provider ollama \
  --base-url http://custom-ollama.local:8000
```

### Model-Specific Settings
Different models have different capabilities:

- **Investigation Model**: Used for initial vulnerability analysis (default: provider's best model)
- **Triage Model**: Used for severity classification (default: provider's efficient model)

Configure both:
```bash
vibeshield init
# Will prompt for both models
```

Or override at runtime:
```bash
vibeshield process --model gpt-4o --triage-model gpt-4o-mini
```
