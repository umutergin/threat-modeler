# Threat Modeler

A CLI tool that performs **STRIDE-based threat modeling** on design documents using Claude, OpenAI, Gemini, or Ollama. It scans folders for supported document types, extracts their content, and produces a prioritized report of **HIGH** and **CRITICAL** security findings.

## How It Works

1. Scans input path(s) for supported design documents
2. Extracts text from each file
3. Sends combined content to the selected model with the STRIDE prompt (`threat_model_prompt.md`)
4. Streams a structured threat model report to the terminal (and optionally saves it)

## Installation

```bash
cd threat_modeler
pip install -e .                  # Anthropic (Claude) support only
pip install -e ".[openai]"        # adds OpenAI + Ollama support
pip install -e ".[gemini]"        # adds Gemini support
pip install -e ".[all]"           # adds all providers
```

### API Keys

Set the environment variable for your chosen provider:

| Provider | Environment Variable |
|----------|----------------------|
| Anthropic (Claude) | `ANTHROPIC_API_KEY` |
| OpenAI | `OPENAI_API_KEY` |
| Gemini | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |
| Ollama | *(none — runs locally)* |

```bash
export ANTHROPIC_API_KEY=sk-ant-...
export OPENAI_API_KEY=sk-...
export GEMINI_API_KEY=...
```

## Usage

```bash
# Scan the current directory (uses Claude by default)
threat-modeler

# Scan a specific folder (recursive)
threat-modeler ./design_docs/

# Single file
threat-modeler architecture.pdf

# Mix of folders and files
threat-modeler ./docs/ api_spec.yaml

# Save the report to a file
threat-modeler ./design_docs/ --output report.md

# Use a different Claude model
threat-modeler ./docs/ --model claude-sonnet-4-6

# Use OpenAI
threat-modeler ./docs/ --model gpt-4o

# Use Gemini
threat-modeler ./docs/ --model gemini-2.0-flash

# Use Ollama (local model, auto-detected)
threat-modeler ./docs/ --model llama3.2

# Override provider auto-detection explicitly
threat-modeler ./docs/ --model my-fine-tuned-model --provider ollama

# Disable streaming (wait for full response)
threat-modeler ./docs/ --no-stream

# Use a custom threat model prompt
threat-modeler ./docs/ --prompt-file my_prompt.md
```

## Provider Auto-Detection

The provider is inferred automatically from the model name. Use `--provider` to override.

| Model prefix | Provider |
|---|---|
| `claude-*` | anthropic |
| `gemini-*` | gemini |
| `gpt-*`, `o1*`, `o3*`, `o4*` | openai |
| anything else | ollama |

Ollama connects to `http://localhost:11434` by default. Override with the `OLLAMA_HOST` environment variable.

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `paths` | `.` (cwd) | Files or folders to analyze |
| `--output, -o` | stdout | Save report to a Markdown file |
| `--model, -m` | `claude-opus-4-6` | Model to use (provider auto-detected from name) |
| `--provider` | auto | Force a specific provider: `anthropic`, `openai`, `gemini`, `ollama` |
| `--max-tokens` | `8192` | Maximum tokens in the response |
| `--no-stream` | off | Wait for full response instead of streaming |
| `--prompt-file` | `threat_model_prompt.md` | Custom STRIDE prompt file |
| `--list-formats` | — | Print supported file extensions and exit |

## Supported File Formats

| Format | Extensions |
|--------|------------|
| PDF | `.pdf` |
| Word | `.docx`, `.doc` |
| Excel | `.xlsx`, `.xls` |
| CSV | `.csv` |
| Text / Markdown | `.txt`, `.md`, `.rst` |
| Data / Config | `.json`, `.yaml`, `.yml`, `.xml` |
| Web | `.html`, `.htm` |

## Output Structure

Each report contains:

- **Executive Summary** — overall security posture and risk level
- **System Overview** — components, trust boundaries, data flows, external entities
- **Threat Findings** — each finding includes:
  - Severity (`CRITICAL` or `HIGH`)
  - STRIDE category
  - Attack vector and prerequisites
  - Step-by-step attack scenario
  - Business impact
  - Recommended mitigations
- **Risk Summary Table** — all findings at a glance
- **Strategic Recommendations** — top architectural improvements

## Customizing the Prompt

The threat modeling behavior is driven by `threat_model_prompt.md`. Edit it to:
- Adjust severity thresholds
- Add domain-specific threat categories (e.g., OWASP API Top 10)
- Change the output format or report structure
- Focus on a specific technology stack or compliance framework

## Requirements

- Python 3.10+
- API key for your chosen provider (see [API Keys](#api-keys) above)
- Dependencies installed via `pip install -e .`
