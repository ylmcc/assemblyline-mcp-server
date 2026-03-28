# Assemblyline Service MCP Server

An MCP (Model Context Protocol) server that gives Claude the tools to scaffold, generate, and validate [Assemblyline](https://github.com/CybercentreCanada/assemblyline) malware analysis services — so you can build a fully working service just by describing what you want.

## Installation

```bash
git clone https://github.com/ylmcc/assemblyline-mcp-server.git
cd assemblyline-mcp-server
pip install .
```

## Configuration

### Claude Code (CLI)

```bash
claude mcp add --transport stdio al-service -- al-service-mcp
```

Scope options:
- Default (local): only available in the current project
- `--scope project`: saved to `.mcp.json`, shareable via git
- `--scope user`: available across all your projects

Verify it registered:
```bash
claude mcp list
```

Restart your Claude Code session for the tools to become available.

### Claude Desktop

**Linux**: `~/.config/Claude/claude_desktop_config.json`
**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "al-service": {
      "command": "al-service-mcp"
    }
  }
}
```

Restart Claude Desktop after saving.

## Usage

Once configured, just describe what you want to Claude. For example:

> "Create an Assemblyline service that parses Rust source files and flags unsafe blocks"

Claude will:
1. Ask whether you want to pin the AL base image to a specific release or use `:stable`
2. Scaffold the service manifest, Python class, and Dockerfile
3. Add appropriate heuristics and result sections
4. Validate the manifest

You can also ask Claude to target a specific output directory:

> "Create the service files in ~/projects/my-service"

## Available Tools

| Tool | Description |
| --- | --- |
| `get_al_version` | Fetches the current AL release from a Helm chart `values.yaml` (CCCS official chart by default, or a custom URL/local path). Use this to pin the base image to a specific release. |
| `create_service` | Generates a complete service scaffold: `service_manifest.yml`, Python service class, and `Dockerfile`. Accepts an optional `al_base_version` to pin the base image (defaults to `:stable`). |
| `add_heuristic` | Generates heuristic YAML for the service manifest, with optional MITRE ATT&CK ID and score cap. |
| `generate_result_section_code` | Generates Python code for a specific result section type with optional heuristic and tagging examples. |
| `validate_manifest` | Validates a `service_manifest.yml` for missing fields, invalid enums, and duplicate heuristic IDs. |
| `list_tags` | Lists valid AL4 tag namespaces by category (network, file, technique, attribution, etc.) with descriptions and examples. |

## Pinning the Base Image

By default the generated Dockerfile uses `FROM cccs/assemblyline-v4-service-base:stable`. If you are targeting a specific AL cluster you can pin to an exact release:

> "What version is the AL cluster running? Use the official CCCS Helm chart."

Claude will call `get_al_version`, show you the current release (e.g. `4.7.2stable3`), and ask whether to pin to it before generating the Dockerfile.

## Requirements

- Python 3.10+
- An MCP-compatible client (Claude Code CLI or Claude Desktop)

## Documentation

- [Assemblyline Service Development Guide](https://cybercentrecanada.github.io/assemblyline4_docs/developer_manual/services/developing_an_assemblyline_service/)
- [Model Context Protocol](https://modelcontextprotocol.io)
