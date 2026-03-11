# VulnMiner - Intelligent Vulnerability Mining Agent

An intelligent vulnerability mining agent using LSP (Language Server Protocol) and LangChain for multi-language code analysis.

## Features

- **Multi-language support**: Java, Python, Go, Rust, JavaScript/TypeScript
- **Dual-track audit model**: Sink-driven + Control-driven + Config-driven
- **Taint analysis**: Data flow tracking from sources to sinks
- **LSP integration**: Semantic code analysis using language servers
- **LangChain Agent**: Intelligent workflow orchestration
- **Pattern matching**: Based on real-world vulnerability patterns

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           VulnMiner Agent                               │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐    │
│  │   Planner   │  │   Memory    │  │  Action     │  │  Reporter   │    │
│  │   (规划)     │  │   (记忆)     │  │  Executor   │  │  (报告)      │    │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘    │
│         └─────────────────┴─────────────────┴─────────────────┘         │
│                              LangChain Agent                             │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                     LSP Client Layer                             │   │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐   │   │
│  │  │ Java    │ │ Python  │ │  Go     │ │  Rust   │ │  ...    │   │   │
│  │  │ (jdtls) │ │(pylsp)  │ │(gopls)  │ │(rust-an)│ │         │   │   │
│  │  └─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘   │   │
│  └─────────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                    Analysis Engine                               │   │
│  │  ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌───────────┐       │   │
│  │  │  Taint    │ │  Call     │ │  CFG      │ │  Pattern  │       │   │
│  │  │ Analysis  │ │  Graph    │ │ Builder   │ │  Matcher  │       │   │
│  │  └───────────┘ └───────────┘ └───────────┘ └───────────┘       │   │
│  └─────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

## Installation

```bash
pip install vulnminer
```

Or install from source:

```bash
git clone https://github.com/vulnminer/vulnminer.git
cd vulnminer
pip install -e ".[dev]"
```

## Quick Start

### Python API

```python
from vulnminer import VulnMiner

# Initialize
miner = VulnMiner(
    language="java",
    lsp_server="jdtls",
    model="claude-3-opus-20240229"
)

# Audit project
results = await miner.audit("/path/to/project")

# Generate report
report = miner.generate_report(results, format="markdown")
print(report)
```

### CLI Usage

```bash
# Scan Java project
vulnminer audit --language java --path ./my-project

# Scan Python project, output JSON
vulnminer audit --language python --path ./app --format json

# Only check SQL injection and command injection
vulnminer audit --language go --path ./api --vulns sql_injection,command_injection
```

## Prerequisites

### Language Servers

VulnMiner requires language servers to be installed:

- **Java**: [jdtls](https://github.com/eclipse/eclipse.jdt.ls)
- **Python**: [python-lsp-server](https://github.com/python-lsp/python-lsp-server) or [pyright](https://github.com/microsoft/pyright)
- **Go**: [gopls](https://golang.org/x/tools/gopls)
- **Rust**: [rust-analyzer](https://rust-analyzer.github.io/)
- **JavaScript/TypeScript**: [typescript-language-server](https://github.com/typescript-language-server/typescript-language-server)

## Configuration

VulnMiner can be configured via `vulnminer.yaml`:

```yaml
# Language server configurations
lsp:
  java:
    command: ["jdtls"]
    root_pattern: ["pom.xml", "build.gradle", ".git"]
  python:
    command: ["pylsp"]
    root_pattern: ["setup.py", "pyproject.toml", ".git"]

# Analysis settings
analysis:
  max_depth: 5
  include_tests: false
  parallel: true

# Vulnerability patterns
patterns:
  - sql_injection
  - command_injection
  - xss
  - ssrf
  - path_traversal
```

## Development

```bash
# Run tests
pytest

# Format code
black src/ tests/
isort src/ tests/

# Type check
mypy src/vulnminer

# Lint
ruff src/ tests/
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.
