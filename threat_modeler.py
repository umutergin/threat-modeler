#!/usr/bin/env python3
"""
STRIDE-based CLI Threat Modeling Tool

Analyzes design documents (PDF, DOCX, XLSX, CSV, TXT, MD) and produces
HIGH/CRITICAL threat findings using Claude, OpenAI, Gemini, or Ollama.
"""

import argparse
import os
import sys
from pathlib import Path


# ── File parsers ──────────────────────────────────────────────────────────────

def extract_text_pdf(path: Path) -> str:
    try:
        import pdfplumber
        text_parts = []
        with pdfplumber.open(path) as pdf:
            for i, page in enumerate(pdf.pages):
                text = page.extract_text()
                if text:
                    text_parts.append(f"[Page {i + 1}]\n{text}")
        return "\n\n".join(text_parts)
    except ImportError:
        sys.exit("Missing dependency: pip install pdfplumber")


def extract_text_docx(path: Path) -> str:
    try:
        import docx
        doc = docx.Document(path)
        parts = []
        for para in doc.paragraphs:
            if para.text.strip():
                parts.append(para.text)
        # Also extract tables
        for table in doc.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells)
                if row_text.strip(" |"):
                    parts.append(row_text)
        return "\n".join(parts)
    except ImportError:
        sys.exit("Missing dependency: pip install python-docx")


def extract_text_xlsx(path: Path) -> str:
    try:
        import openpyxl
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        parts = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            parts.append(f"=== Sheet: {sheet_name} ===")
            for row in ws.iter_rows(values_only=True):
                row_text = " | ".join(str(cell) for cell in row if cell is not None)
                if row_text.strip():
                    parts.append(row_text)
        return "\n".join(parts)
    except ImportError:
        sys.exit("Missing dependency: pip install openpyxl")


def extract_text_csv(path: Path) -> str:
    import csv
    parts = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        for row in reader:
            parts.append(" | ".join(row))
    return "\n".join(parts)


def extract_text_plain(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


EXTRACTORS = {
    ".pdf":  extract_text_pdf,
    ".docx": extract_text_docx,
    ".doc":  extract_text_docx,
    ".xlsx": extract_text_xlsx,
    ".xls":  extract_text_xlsx,
    ".csv":  extract_text_csv,
    ".txt":  extract_text_plain,
    ".md":   extract_text_plain,
    ".rst":  extract_text_plain,
    ".json": extract_text_plain,
    ".yaml": extract_text_plain,
    ".yml":  extract_text_plain,
    ".xml":  extract_text_plain,
    ".html": extract_text_plain,
    ".htm":  extract_text_plain,
}


def extract_text(path: Path) -> str:
    suffix = path.suffix.lower()
    extractor = EXTRACTORS.get(suffix)
    if extractor is None:
        print(f"[warn] Unsupported file type '{suffix}', attempting plain text extraction.")
        extractor = extract_text_plain
    return extractor(path)


# ── Provider detection ────────────────────────────────────────────────────────

def detect_provider(model: str) -> str:
    """Infer the provider from the model name."""
    m = model.lower()
    if m.startswith("claude"):
        return "anthropic"
    if m.startswith("gemini"):
        return "gemini"
    if m.startswith(("gpt-", "o1", "o3", "o4", "text-davinci")):
        return "openai"
    return "ollama"


# ── Threat modeling backends ──────────────────────────────────────────────────

def _print_header() -> None:
    print("\n" + "=" * 70)
    print("  STRIDE THREAT MODEL ANALYSIS")
    print("=" * 70 + "\n")


def _run_anthropic(system_message: str, user_message: str, model: str, max_tokens: int, stream: bool) -> str:
    try:
        import anthropic
    except ImportError:
        sys.exit("Missing dependency: pip install anthropic")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        sys.exit(
            "[error] ANTHROPIC_API_KEY environment variable is not set.\n"
            "  Export it with: export ANTHROPIC_API_KEY=sk-ant-..."
        )

    client = anthropic.Anthropic(api_key=api_key)

    if stream:
        _print_header()
        parts = []
        with client.messages.stream(
            model=model,
            max_tokens=max_tokens,
            system=system_message,
            messages=[{"role": "user", "content": user_message}],
        ) as stream_ctx:
            for text in stream_ctx.text_stream:
                print(text, end="", flush=True)
                parts.append(text)
        print("\n")
        return "".join(parts)
    else:
        response = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system_message,
            messages=[{"role": "user", "content": user_message}],
        )
        return response.content[0].text


def _run_openai(system_message: str, user_message: str, model: str, max_tokens: int, stream: bool) -> str:
    try:
        from openai import OpenAI
    except ImportError:
        sys.exit("Missing dependency: pip install openai")

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        sys.exit(
            "[error] OPENAI_API_KEY environment variable is not set.\n"
            "  Export it with: export OPENAI_API_KEY=sk-..."
        )

    client = OpenAI(api_key=api_key)
    messages = [
        {"role": "system", "content": system_message},
        {"role": "user", "content": user_message},
    ]

    if stream:
        _print_header()
        parts = []
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=messages,
            stream=True,
        )
        for chunk in response:
            text = chunk.choices[0].delta.content or ""
            print(text, end="", flush=True)
            parts.append(text)
        print("\n")
        return "".join(parts)
    else:
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=messages,
        )
        return response.choices[0].message.content


def _run_gemini(system_message: str, user_message: str, model: str, max_tokens: int, stream: bool) -> str:
    try:
        import google.generativeai as genai
    except ImportError:
        sys.exit("Missing dependency: pip install google-generativeai")

    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        sys.exit(
            "[error] GEMINI_API_KEY (or GOOGLE_API_KEY) environment variable is not set.\n"
            "  Export it with: export GEMINI_API_KEY=..."
        )

    genai.configure(api_key=api_key)
    generation_config = genai.GenerationConfig(max_output_tokens=max_tokens)
    model_obj = genai.GenerativeModel(model, system_instruction=system_message)

    if stream:
        _print_header()
        parts = []
        response = model_obj.generate_content(
            user_message,
            generation_config=generation_config,
            stream=True,
        )
        for chunk in response:
            text = chunk.text
            print(text, end="", flush=True)
            parts.append(text)
        print("\n")
        return "".join(parts)
    else:
        response = model_obj.generate_content(
            user_message,
            generation_config=generation_config,
        )
        return response.text


def _run_ollama(system_message: str, user_message: str, model: str, max_tokens: int, stream: bool) -> str:
    """Use Ollama via its OpenAI-compatible API (http://localhost:11434/v1)."""
    try:
        from openai import OpenAI
    except ImportError:
        sys.exit("Missing dependency: pip install openai")

    base_url = os.environ.get("OLLAMA_HOST", "http://localhost:11434") + "/v1"
    client = OpenAI(base_url=base_url, api_key="ollama")
    messages = [
        {"role": "system", "content": system_message},
        {"role": "user", "content": user_message},
    ]

    if stream:
        _print_header()
        parts = []
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=messages,
            stream=True,
        )
        for chunk in response:
            text = chunk.choices[0].delta.content or ""
            print(text, end="", flush=True)
            parts.append(text)
        print("\n")
        return "".join(parts)
    else:
        response = client.chat.completions.create(
            model=model,
            max_tokens=max_tokens,
            messages=messages,
        )
        return response.choices[0].message.content


_BACKENDS = {
    "anthropic": _run_anthropic,
    "openai":    _run_openai,
    "gemini":    _run_gemini,
    "ollama":    _run_ollama,
}


def load_prompt(prompt_path: Path) -> str:
    return prompt_path.read_text(encoding="utf-8")


def run_threat_model(
    document_text: str,
    prompt: str,
    model: str,
    max_tokens: int,
    stream: bool,
    provider: str | None = None,
) -> str:
    resolved_provider = provider or detect_provider(model)
    backend = _BACKENDS.get(resolved_provider)
    if backend is None:
        sys.exit(f"[error] Unknown provider '{resolved_provider}'. Choose from: {', '.join(_BACKENDS)}")

    system_message = prompt
    user_message = (
        "Please perform a comprehensive STRIDE threat model analysis on the "
        "following design document. Follow the instructions in your system prompt "
        "exactly. Only report HIGH and CRITICAL severity findings.\n\n"
        "--- DOCUMENT START ---\n"
        f"{document_text}\n"
        "--- DOCUMENT END ---"
    )

    return backend(system_message, user_message, model, max_tokens, stream)


# ── Output ────────────────────────────────────────────────────────────────────

def save_output(content: str, output_path: Path) -> None:
    output_path.write_text(content, encoding="utf-8")
    print(f"[+] Report saved to: {output_path}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def collect_files(paths: list[Path]) -> list[Path]:
    """Expand a list of files/folders into a deduplicated list of supported files."""
    found: dict[Path, None] = {}  # ordered set via dict
    for p in paths:
        if not p.exists():
            sys.exit(f"[error] Path not found: {p}")
        if p.is_file():
            if p.suffix.lower() in EXTRACTORS:
                found[p.resolve()] = None
            else:
                print(f"[warn] Skipping unsupported file: {p.name}")
        elif p.is_dir():
            matched = sorted(
                f for f in p.rglob("*")
                if f.is_file() and f.suffix.lower() in EXTRACTORS
            )
            if not matched:
                print(f"[warn] No supported files found in: {p}")
            for f in matched:
                found[f.resolve()] = None
        else:
            sys.exit(f"[error] Not a file or directory: {p}")

    result = list(found.keys())
    if not result:
        sys.exit("[error] No supported design documents found in the provided paths.")
    return result


def build_parser() -> argparse.ArgumentParser:
    providers = sorted(_BACKENDS)
    parser = argparse.ArgumentParser(
        prog="threat-modeler",
        description=(
            "STRIDE-based threat modeling CLI. Analyzes design documents and "
            "produces HIGH/CRITICAL security findings using Claude, OpenAI, "
            "Gemini, or Ollama."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  threat-modeler                                    # scan current directory
  threat-modeler ./design_docs/                     # scan a folder recursively
  threat-modeler design.pdf                         # single file
  threat-modeler docs/ api_spec.yaml                # folder + extra file
  threat-modeler . --output report.md
  threat-modeler ./docs --model claude-sonnet-4-6
  threat-modeler ./docs --model gpt-4o
  threat-modeler ./docs --model gemini-2.0-flash
  threat-modeler ./docs --model llama3.2            # Ollama (auto-detected)
  threat-modeler ./docs --model my-model --provider ollama

Provider auto-detection (override with --provider):
  claude-*          → anthropic  (requires ANTHROPIC_API_KEY)
  gemini-*          → gemini     (requires GEMINI_API_KEY or GOOGLE_API_KEY)
  gpt-*, o1*, o3*   → openai     (requires OPENAI_API_KEY)
  anything else     → ollama     (requires Ollama running at localhost:11434
                                  or OLLAMA_HOST env var)

Supported formats:
  PDF, DOCX, DOC, XLSX, XLS, CSV, TXT, MD, RST,
  JSON, YAML, YML, XML, HTML
        """,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help=(
            "Files or folders to analyze. Folders are scanned recursively for "
            "all supported document types. Defaults to the current directory if omitted."
        ),
    )
    parser.add_argument(
        "--prompt-file",
        metavar="PATH",
        default=None,
        help="Path to the threat model prompt file (default: threat_model_prompt.md next to this script)",
    )
    parser.add_argument(
        "--output", "-o",
        metavar="PATH",
        default=None,
        help="Save the report to this file (Markdown). Printed to stdout if omitted.",
    )
    parser.add_argument(
        "--model", "-m",
        default="claude-opus-4-6",
        help="Model to use (default: claude-opus-4-6). Provider is auto-detected from the name.",
    )
    parser.add_argument(
        "--provider",
        choices=providers,
        default=None,
        metavar="PROVIDER",
        help=f"Override provider auto-detection. Choices: {', '.join(providers)}",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=8192,
        help="Maximum tokens for the response (default: 8192)",
    )
    parser.add_argument(
        "--no-stream",
        action="store_true",
        help="Disable streaming output (wait for full response)",
    )
    parser.add_argument(
        "--list-formats",
        action="store_true",
        help="List supported file formats and exit",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_formats:
        print("Supported file formats:")
        for ext in sorted(EXTRACTORS):
            print(f"  {ext}")
        sys.exit(0)

    # Resolve prompt file
    if args.prompt_file:
        prompt_path = Path(args.prompt_file)
    else:
        prompt_path = Path(__file__).parent / "threat_model_prompt.md"

    if not prompt_path.exists():
        sys.exit(f"[error] Prompt file not found: {prompt_path}")

    # Resolve input paths (files and/or folders), default to cwd
    raw_paths = [Path(p) for p in args.paths] if args.paths else [Path(".")]
    input_paths = collect_files(raw_paths)

    provider = args.provider or detect_provider(args.model)

    print(f"[*] Found {len(input_paths)} file(s) to analyze:")
    for p in input_paths:
        print(f"    {p}")
    print(f"[*] Loading prompt from: {prompt_path}")
    prompt = load_prompt(prompt_path)

    # Extract text from all input files
    all_text_parts = []
    for path in input_paths:
        print(f"[*] Extracting text from: {path.name} ({path.suffix})")
        text = extract_text(path)
        if not text.strip():
            print(f"[warn] No text extracted from: {path.name}")
            continue
        all_text_parts.append(f"### File: {path.name}\n\n{text}")

    if not all_text_parts:
        sys.exit("[error] No text could be extracted from the provided files.")

    combined_text = "\n\n" + ("=" * 60) + "\n\n".join(all_text_parts)
    print(f"[*] Total extracted text: {len(combined_text):,} characters")
    print(f"[*] Provider: {provider} | Model: {args.model} | Max tokens: {args.max_tokens}")

    stream = not args.no_stream
    result = run_threat_model(
        document_text=combined_text,
        prompt=prompt,
        model=args.model,
        max_tokens=args.max_tokens,
        stream=stream,
        provider=provider,
    )

    if not stream:
        _print_header()
        print(result)

    if args.output:
        output_path = Path(args.output)
        save_output(result, output_path)


if __name__ == "__main__":
    main()
