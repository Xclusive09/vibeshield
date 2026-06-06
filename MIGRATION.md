# Migration Guide: Gemini to Multi-Provider Support

This guide helps users migrate from Vibeshield 1.0 (Gemini-only) to Vibeshield 1.1+ (multi-provider).

## What's Changing

### Old Setup (v1.0)
- Only Google Gemini supported
- Required `GEMINI_API_KEY` environment variable
- Hard-coded models: `GEMINI_MODEL` and `GEMINI_TRIAGE_MODEL`

### New Setup (v1.1+)
- Supports OpenAI, Anthropic, Google Gemini, and Ollama
- Configuration stored in `~/.config/vibeshield/config.json`
- Interactive setup with `vibeshield init`
- CLI flags for runtime overrides

## Migration Steps

### Option 1: Interactive Setup (Recommended)

```bash
# Run the new init command
vibeshield init

# Select your preferred provider:
# - Keep using Gemini: Select "Google Gemini (1.5-pro, 2.0-flash, etc.)"
# - Or switch to: OpenAI, Anthropic, or local Ollama
```

### Option 2: Environment Variables (No Change Required)

If you prefer not to change anything, Vibeshield will still check `GEMINI_API_KEY`:

```bash
# Your existing setup still works!
export GEMINI_API_KEY=xxx
vibeshield scan ./src
```

**However**, we recommend migrating to the new setup for:
- Support for other LLM providers
- Persistent configuration
- Better security practices
- CLI flag overrides

### Option 3: Manual Configuration

Create `~/.config/vibeshield/config.json`:

```json
{
  "provider": "gemini",
  "apiKey": "your-gemini-key",
  "model": "gemini-1.5-pro",
  "triageModel": "gemini-2.0-flash-lite",
  "concurrency": 5
}
```

## Breaking Changes

### Old Syntax
```bash
# v1.0
export GEMINI_API_KEY=xxx
export GEMINI_MODEL=gemini-2.0-flash
export GEMINI_TRIAGE_MODEL=gemini-1.5-flash-8b
vibeshield process
```

### New Syntax
```bash
# v1.1+ (use init for persistent config)
vibeshield init
# Or use CLI flags
vibeshield process --provider gemini --model gemini-1.5-pro
```

## Provider Equivalents

If migrating to a different provider, note these model equivalences:

| Task | Gemini | OpenAI | Anthropic |
|------|--------|--------|-----------|
| Investigation | gemini-1.5-pro | gpt-4o-mini | claude-3-5-sonnet |
| Triage | gemini-2.0-flash-lite | gpt-3.5-turbo | claude-3-haiku |
| Revalidation | gemini-1.5-pro | gpt-4o-mini | claude-3-5-sonnet |

## Configuration File Location

New config file location: `~/.config/vibeshield/config.json`

```bash
# View your current configuration
cat ~/.config/vibeshield/config.json

# Edit manually if needed
vim ~/.config/vibeshield/config.json

# Or reconfigure via init
vibeshield init
```

## Backwards Compatibility

**Gemini-only users**: Your existing `GEMINI_API_KEY` environment variable will still work! 

However, the precedence order is now:
1. CLI flags (new)
2. Config file `~/.config/vibeshield/config.json` (new)
3. Provider-specific env var (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, etc.)

So if you have `GEMINI_API_KEY` set, Vibeshield will use it, but configuration file takes precedence.

## Troubleshooting Migration

### "No API key found"
Your API key wasn't migrated. Run:
```bash
vibeshield init
```

### Config file not being used
Check location: `~/.config/vibeshield/config.json`
```bash
ls -la ~/.config/vibeshield/config.json
```

### Environment variable still being used
To prioritize config file over env vars, ensure config file exists:
```bash
vibeshield init
```

### Need old Gemini behavior
Set explicit config:
```json
{
  "provider": "gemini",
  "apiKey": "your-key",
  "model": "gemini-1.5-pro",
  "triageModel": "gemini-2.0-flash-lite"
}
```

## New Features to Try

### Multi-Provider Support
```bash
# Try different providers on the same codebase
vibeshield scan ./src
vibeshield process --provider openai
# Then compare with:
vibeshield process --provider anthropic
```

### Model Switching
```bash
# Use powerful model for investigation
vibeshield process --model gpt-4o

# Use cheap model for triage
vibeshield triage --triage-model gpt-3.5-turbo
```

### Local LLM Support
```bash
# No API key needed!
vibeshield init
# Select: Ollama (local LLM)
# Enter: http://localhost:11434
vibeshield process
```

## Full Documentation

See [CONFIG.md](./CONFIG.md) for comprehensive configuration guide.

## Questions?

For issues during migration:
1. Run `vibeshield --help` to see all options
2. Check `CONFIG.md` for provider-specific setup
3. Run `vibeshield init --help`
