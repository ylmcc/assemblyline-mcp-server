#!/usr/bin/env python3
"""
Assemblyline Service MCP Server
Provides tools for developing Assemblyline services
"""

import json
import os
from pathlib import Path
from typing import Any
from mcp.server import Server
from mcp.types import Tool, TextContent, ImageContent, EmbeddedResource
import mcp.server.stdio

app = Server("al-service-mcp")

# Service manifest template
SERVICE_MANIFEST_TEMPLATE = """name: {name}
version: $SERVICE_TAG
description: >
  {description}

accepts: {accepts}
rejects: {rejects}

stage: {stage}
category: {category}

file_required: {file_required}
timeout: {timeout}
disable_cache: false

enabled: true
is_external: false
licence_count: 0

{heuristics_section}

docker_config:
  image: {docker_image}
  cpu_cores: {cpu_cores}
  ram_mb: {ram_mb}
"""

# Service class template
SERVICE_CLASS_TEMPLATE = """from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.result import Result, {result_imports}
# Optional: record structured ontology results (malware families, attribution, etc.)
# from assemblyline_v4_service.common.ontologyhelper import OntologyHelper


class {class_name}(ServiceBase):
    def __init__(self, config=None):
        super({class_name}, self).__init__(config)

    def start(self):
        # Startup actions: warm up resources, load models, etc.
        self.log.info(f"start() from {{self.service_attributes.name}} service called")

    def execute(self, request):
        # Main service logic
        result = Result()

        # File information from Assemblyline's file identification
        file_path = request.file_path
        file_type = request.file_type  # e.g., "document/office/word", "code/python"

        # Route based on file type (custom types must be registered in AL admin)
        # if file_type.startswith("code/"):
        #     self._handle_code(request, result)
        # elif file_type.startswith("document/"):
        #     self._handle_document(request, result)

{result_section_code}

        # Save result
        request.result = result
"""

# Dockerfile template
DOCKERFILE_TEMPLATE = """FROM cccs/assemblyline-v4-service-base:{al_base_version}

ENV SERVICE_PATH {service_module}.{class_name}

USER root

# Install dependencies
{install_deps}

USER assemblyline

WORKDIR /opt/al_service
COPY . .
"""

@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="create_service",
            description="Generate a complete Assemblyline service scaffold with service class, manifest, and Dockerfile. Call get_al_version before this tool to discover the current AL release version and ask the user whether to pin the base image.",
            inputSchema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Service display name (e.g., 'MyScanner')"},
                    "description": {"type": "string", "description": "Service description"},
                    "docker_registry": {"type": "string", "description": "Docker registry and organization (e.g., 'myorg' for Docker Hub, 'ghcr.io/myorg' for GitHub). Use '${REGISTRY}' as a variable placeholder for dynamic registry configuration.", "default": "${REGISTRY}"},
                    "accepts": {"type": "string", "description": "File type regex pattern to accept", "default": ".*"},
                    "rejects": {"type": "string", "description": "File type regex pattern to reject", "default": "empty|metadata/.*"},
                    "stage": {"type": "string", "enum": ["FILTER", "EXTRACT", "CORE", "SECONDARY", "POST", "REVIEW"], "default": "CORE"},
                    "category": {"type": "string", "enum": ["Antivirus", "Dynamic Analysis", "External", "Extraction", "Filtering", "Internet Connected", "Networking", "Static Analysis"], "default": "Static Analysis"},
                    "file_required": {"type": "boolean", "default": True},
                    "timeout": {"type": "integer", "default": 60},
                    "result_sections": {"type": "array", "items": {"type": "string", "enum": ["TEXT", "KEY_VALUE", "TABLE", "PROCESS_TREE", "URL", "JSON", "MEMORY_DUMP", "GRAPH", "IMAGE", "TIMELINE", "SANDBOX"]}, "description": "Result section types to include examples for"},
                    "python_packages": {"type": "array", "items": {"type": "string"}, "description": "Python packages to install", "default": []},
                    "output_directory": {"type": "string", "description": "Directory to write service files to. If provided, creates the directory and writes all files. If not provided, returns file contents as text."},
                    "al_base_version": {"type": "string", "description": "AL service base image tag (e.g. '4.7.2stable3'). Default 'stable' (floating, always latest stable release). Call get_al_version first to discover the current pinned release and confirm with the user before setting this.", "default": "stable"},
                },
                "required": ["name", "description"]
            }
        ),
        Tool(
            name="add_heuristic",
            description="Generate heuristic configuration for service manifest",
            inputSchema={
                "type": "object",
                "properties": {
                    "heur_id": {"type": "integer", "description": "Unique heuristic ID"},
                    "name": {"type": "string", "description": "Heuristic name"},
                    "description": {"type": "string", "description": "What this heuristic detects"},
                    "score": {"type": "integer", "description": "Score value (negative for safe, positive for suspicious/malicious)"},
                    "filetype": {"type": "string", "default": "*"},
                    "attack_id": {"type": "string", "description": "MITRE ATT&CK ID (e.g., T1027)", "default": ""},
                    "max_score": {"type": "integer", "description": "Maximum score cap", "default": None},
                },
                "required": ["heur_id", "name", "description", "score"]
            }
        ),
        Tool(
            name="generate_result_section_code",
            description="Generate Python code for different result section types",
            inputSchema={
                "type": "object",
                "properties": {
                    "section_type": {"type": "string", "enum": ["TEXT", "KEY_VALUE", "ORDERED_KEY_VALUE", "TABLE", "PROCESS_TREE", "URL", "JSON", "MEMORY_DUMP", "GRAPH", "IMAGE", "TIMELINE", "SANDBOX", "MULTI"]},
                    "section_title": {"type": "string", "description": "Title for the result section"},
                    "with_heuristic": {"type": "boolean", "default": False, "description": "Include heuristic example"},
                    "with_tags": {"type": "boolean", "default": False, "description": "Include tagging example"},
                },
                "required": ["section_type", "section_title"]
            }
        ),
        Tool(
            name="validate_manifest",
            description="Validate a service_manifest.yml file for common issues",
            inputSchema={
                "type": "object",
                "properties": {
                    "manifest_content": {"type": "string", "description": "YAML content of the service manifest"},
                },
                "required": ["manifest_content"]
            }
        ),
        Tool(
            name="list_tags",
            description="List valid AL4 tag namespaces organized by category, with descriptions and examples. Use this to find the correct tag to apply when writing result sections.",
            inputSchema={
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": "Filter by category (e.g. 'network', 'file', 'technique'). Omit to return all categories.",
                        "enum": ["attribution", "av", "cert", "code", "dynamic", "file", "info", "network", "source", "technique", "vector"]
                    }
                },
                "required": []
            }
        ),
        Tool(
            name="get_al_version",
            description=(
                "Fetch the current Assemblyline release version from a Helm chart values.yaml. "
                "Before calling this tool, ask the developer where their Helm chart values.yaml is located "
                "(official CCCS chart on GitHub, a private/internal URL, or a local file path). "
                "After getting the result, present the discovered version to the developer and ask whether "
                "to pin the base image to that version or keep the floating ':stable' tag. "
                "Then pass their choice as al_base_version to create_service."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "helm_chart_url": {
                        "type": "string",
                        "description": "URL or local file path to values.yaml. Defaults to the official CCCS Helm chart on GitHub. Ask the user for this value before calling — they may have a private/internal copy."
                    }
                },
                "required": []
            }
        ),
    ]

@app.call_tool()
async def call_tool(name: str, arguments: Any) -> list[TextContent]:
    if name == "create_service":
        return await create_service(arguments)
    elif name == "add_heuristic":
        return await add_heuristic(arguments)
    elif name == "generate_result_section_code":
        return await generate_result_section_code(arguments)
    elif name == "validate_manifest":
        return await validate_manifest(arguments)
    elif name == "list_tags":
        return await list_tags(arguments)
    elif name == "get_al_version":
        return await get_al_version(arguments)
    else:
        raise ValueError(f"Unknown tool: {name}")

async def create_service(args: dict) -> list[TextContent]:
    """Generate complete service scaffold"""
    service_name = args["name"]
    service_name_lower = service_name.lower().replace(" ", "_")
    class_name = service_name.replace(" ", "")

    # Determine result section imports and code
    result_sections = args.get("result_sections", ["TEXT"])
    imports, section_code = generate_section_imports_and_code(result_sections)

    # Generate heuristics section if needed
    heuristics_section = ""
    if args.get("result_sections"):
        heuristics_section = """heuristics:
  - description: Example heuristic
    filetype: "*"
    heur_id: 1
    name: Suspicious indicator
    score: 100"""

    # Build docker image name with validation
    docker_registry = args.get("docker_registry", "${REGISTRY}")
    docker_image = f"{docker_registry}/assemblyline-service-{service_name_lower}:$SERVICE_TAG"

    # Create service manifest
    manifest = SERVICE_MANIFEST_TEMPLATE.format(
        name=service_name,
        description=args["description"],
        accepts=args.get("accepts", ".*"),
        rejects=args.get("rejects", "empty|metadata/.*"),
        stage=args.get("stage", "CORE"),
        category=args.get("category", "Static Analysis"),
        file_required=str(args.get("file_required", True)).lower(),
        timeout=args.get("timeout", 60),
        docker_image=docker_image,
        cpu_cores=args.get("cpu_cores", 1.0),
        ram_mb=args.get("ram_mb", 512),
        heuristics_section=heuristics_section
    )

    # Create service class
    service_class = SERVICE_CLASS_TEMPLATE.format(
        class_name=class_name,
        result_imports=imports,
        result_section_code=section_code
    )

    # Create Dockerfile
    python_packages = args.get("python_packages", [])
    if python_packages:
        install_deps = f"RUN pip install --no-cache-dir {' '.join(python_packages)}"
    else:
        install_deps = "# RUN pip install --no-cache-dir <your-dependencies>"

    al_base_version = args.get("al_base_version", "stable")
    dockerfile = DOCKERFILE_TEMPLATE.format(
        service_module=service_name_lower,
        class_name=class_name,
        install_deps=install_deps,
        al_base_version=al_base_version,
    )

    # Check if we should write to disk
    output_directory = args.get("output_directory")

    if output_directory:
        # Write files to the specified directory
        output_path = Path(output_directory)
        output_path.mkdir(parents=True, exist_ok=True)

        # Write service manifest
        manifest_path = output_path / "service_manifest.yml"
        manifest_path.write_text(manifest)

        # Write service class
        service_path = output_path / f"{service_name_lower}.py"
        service_path.write_text(service_class)

        # Write Dockerfile
        dockerfile_path = output_path / "Dockerfile"
        dockerfile_path.write_text(dockerfile)

        output = f"""# Assemblyline Service: {service_name}

Created service scaffold in `{output_directory}`:

- `service_manifest.yml` - Service configuration
- `{service_name_lower}.py` - Service implementation
- `Dockerfile` - Container definition

## Next Steps:
1. Implement your service logic in the `execute()` method
2. Add any required Python packages to the Dockerfile
3. Test your service locally
"""
    else:
        output = f"""# Assemblyline Service: {service_name}

Created service scaffold with the following files:

## 1. service_manifest.yml
```yaml
{manifest}
```

## 2. {service_name_lower}.py
```python
{service_class}
```

## 3. Dockerfile
```dockerfile
{dockerfile}
```

## Next Steps:
1. Create a directory for your service: `mkdir {service_name_lower}`
2. Save each file in the directory
3. Implement your service logic in the `execute()` method
4. Add any required Python packages to the Dockerfile
5. Test your service locally
"""

    return [TextContent(type="text", text=output)]

async def add_heuristic(args: dict) -> list[TextContent]:
    """Generate heuristic YAML configuration"""
    heuristic = f"""  - description: {args['description']}
    filetype: {args.get('filetype', '*')}
    heur_id: {args['heur_id']}
    name: {args['name']}
    score: {args['score']}"""

    if args.get("attack_id"):
        heuristic += f"\n    attack_id: {args['attack_id']}"

    if args.get("max_score"):
        heuristic += f"\n    max_score: {args['max_score']}"

    output = f"""Add this heuristic to your service_manifest.yml under the 'heuristics:' section:

```yaml
{heuristic}
```

Usage in your service code:
```python
from assemblyline_v4_service.common.result import Heuristic

# Set heuristic on a result section
section.set_heuristic({args['heur_id']})

# Or create heuristic with signature
heuristic = Heuristic({args['heur_id']}, signature="my_signature_name")
section.set_heuristic(heuristic)
```
"""

    return [TextContent(type="text", text=output)]

def generate_section_imports_and_code(section_types: list) -> tuple[str, str]:
    """Generate imports and example code for result sections"""
    imports = set()
    code_parts = []

    for section_type in section_types:
        if section_type == "TEXT":
            imports.add("ResultTextSection")
            code_parts.append("""        # Text section
        text_section = ResultTextSection('Analysis Results')
        text_section.add_line("Finding: suspicious pattern detected")
        text_section.add_tag("technique.obfuscation", "base64")
        result.add_section(text_section)
""")

        elif section_type == "KEY_VALUE":
            imports.add("ResultKeyValueSection")
            code_parts.append("""        # Key-Value section
        kv_section = ResultKeyValueSection('File Metadata')
        kv_section.set_item('file_size', 12345)
        kv_section.set_item('entropy', 7.8)
        kv_section.add_tag("file.pe.sections.name", ".text")
        result.add_section(kv_section)
""")

        elif section_type == "ORDERED_KEY_VALUE":
            imports.add("ResultOrderedKeyValueSection")
            code_parts.append("""        # Ordered key-value section (preserves insertion order)
        okv_section = ResultOrderedKeyValueSection('Ordered Attributes')
        okv_section.set_item('stage', 'dropper')
        okv_section.set_item('confidence', 'high')
        result.add_section(okv_section)
""")

        elif section_type == "TABLE":
            imports.add("ResultTableSection")
            imports.add("TableRow")
            code_parts.append("""        # Table section
        table_section = ResultTableSection('Detected Indicators')
        table_section.add_row(TableRow(indicator="192.168.1.1", type="IP", severity="high"))
        table_section.add_row(TableRow(indicator="evil.com", type="domain", severity="medium"))
        table_section.add_tag("attribution.family", "mirai")
        result.add_section(table_section)
""")

        elif section_type == "PROCESS_TREE":
            imports.add("ResultProcessTreeSection")
            imports.add("ProcessItem")
            code_parts.append("""        # Process tree section
        proc_section = ResultProcessTreeSection('Process Activity')
        parent_proc = ProcessItem(100, "malware.exe", "C:\\\\malware.exe")
        child_proc = ProcessItem(200, "cmd.exe", "cmd.exe /c whoami")
        parent_proc.add_child_process(child_proc)
        proc_section.add_process(parent_proc)
        proc_section.add_tag("dynamic.process.file.name", "malware.exe")
        result.add_section(proc_section)
""")

        elif section_type == "URL":
            imports.add("ResultURLSection")
            code_parts.append("""        # URL section
        url_section = ResultURLSection('Network Indicators')
        url_section.add_url("https://malicious.example.com/payload", name="C2 Server")
        url_section.add_tag("network.static.domain", "malicious.example.com")
        url_section.add_tag("network.static.uri", "https://malicious.example.com/payload")
        result.add_section(url_section)
""")

        elif section_type == "JSON":
            imports.add("ResultJSONSection")
            code_parts.append("""        # JSON section
        json_section = ResultJSONSection('Raw Analysis Data')
        json_section.set_json({"findings": ["item1", "item2"], "confidence": 0.95})
        result.add_section(json_section)
""")

        elif section_type == "MEMORY_DUMP":
            imports.add("ResultMemoryDumpSection")
            code_parts.append("""        # Memory dump section
        mem_section = ResultMemoryDumpSection('Memory Strings')
        mem_section.add_line("http://evil.com")
        mem_section.add_line("cmd.exe /c net user")
        result.add_section(mem_section)
""")

        elif section_type == "GRAPH":
            imports.add("ResultGraphSection")
            code_parts.append("""        # Graph section (colourmap heatmap)
        graph_section = ResultGraphSection('Entropy Heatmap')
        graph_section.set_colormap(
            cmap_min=0, cmap_max=8,
            values=[3.2, 5.6, 7.9, 4.1, 6.8]
        )
        result.add_section(graph_section)
""")

        elif section_type == "IMAGE":
            imports.add("ResultImageSection")
            code_parts.append("""        # Image section
        image_section = ResultImageSection('Screenshot')
        # image_section.add_image(image_path, name="screenshot.png", description="Captured screenshot")
        result.add_section(image_section)
""")

        elif section_type == "TIMELINE":
            imports.add("ResultTimelineSection")
            code_parts.append("""        # Timeline section
        timeline_section = ResultTimelineSection('Event Timeline')
        timeline_section.add_node(
            title="File dropped",
            content="malware.exe written to disk",
            opposite="T+0s"
        )
        timeline_section.add_node(
            title="Network connection",
            content="Connected to 192.168.1.1:443",
            opposite="T+2s"
        )
        result.add_section(timeline_section)
""")

        elif section_type == "MULTI":
            imports.add("ResultMultiSection")
            imports.add("TextSectionBody")
            imports.add("KVSectionBody")
            code_parts.append("""        # Multi section (combines multiple body types)
        multi_section = ResultMultiSection('Combined Results')
        text_body = TextSectionBody()
        text_body.add_line("Summary: suspicious activity detected")
        multi_section.add_section_part(text_body)
        kv_body = KVSectionBody()
        kv_body.set_item('confidence', 'high')
        kv_body.set_item('score', 750)
        multi_section.add_section_part(kv_body)
        result.add_section(multi_section)
""")

    import_str = ", ".join(sorted(imports)) if imports else ""
    code_str = "\n".join(code_parts) if code_parts else "        # TODO: Add your result sections here\n"

    return import_str, code_str

async def generate_result_section_code(args: dict) -> list[TextContent]:
    """Generate code snippet for a specific result section type"""
    section_type = args["section_type"]
    title = args["section_title"]
    with_heuristic = args.get("with_heuristic", False)
    with_tags = args.get("with_tags", False)

    snippets = {
        "TEXT": f"""from assemblyline_v4_service.common.result import ResultTextSection{', Heuristic' if with_heuristic else ''}

section = ResultTextSection('{title}')
section.add_line("First line of text")
section.add_lines(["Line 2", "Line 3"])
{f"section.set_heuristic(1)  # Set heuristic ID" if with_heuristic else ""}
{f'section.add_tag("network.static.ip", "192.168.1.1")' if with_tags else ""}
result.add_section(section)""",

        "KEY_VALUE": f"""from assemblyline_v4_service.common.result import ResultKeyValueSection

section = ResultKeyValueSection('{title}')
section.set_item('key1', 'value1')
section.update_items({{'key2': 123, 'key3': True}})
{f"section.set_heuristic(1)" if with_heuristic else ""}
result.add_section(section)""",

        "TABLE": f"""from assemblyline_v4_service.common.result import ResultTableSection, TableRow

section = ResultTableSection('{title}')
section.add_row(TableRow(column1="value1", column2="value2", column3=123))
section.add_row(TableRow(column1="value3", column2="value4", column3=456))
{f"section.set_heuristic(1)" if with_heuristic else ""}
result.add_section(section)""",

        "PROCESS_TREE": f"""from assemblyline_v4_service.common.result import ResultProcessTreeSection, ProcessItem

section = ResultProcessTreeSection('{title}')
proc = ProcessItem(1234, "process.exe", "C:\\\\process.exe -arg")
proc.add_signature("suspicious_behavior", 100)
section.add_process(proc)
result.add_section(section)""",

        "URL": f"""from assemblyline_v4_service.common.result import ResultURLSection

section = ResultURLSection('{title}')
section.add_url("https://example.com/path", name="Display Name")
section.add_tag("network.static.domain", "example.com")
result.add_section(section)""",

        "JSON": f"""from assemblyline_v4_service.common.result import ResultJSONSection

section = ResultJSONSection('{title}')
section.set_json({{"key": "value", "list": [1, 2, 3]}})
result.add_section(section)""",

        "ORDERED_KEY_VALUE": f"""from assemblyline_v4_service.common.result import ResultOrderedKeyValueSection

section = ResultOrderedKeyValueSection('{title}')
section.set_item('stage', 'dropper')
section.set_item('confidence', 'high')
section.set_item('family', 'mirai')
{f"section.set_heuristic(1)" if with_heuristic else ""}
{f'section.add_tag("attribution.family", "mirai")' if with_tags else ""}
result.add_section(section)""",

        "MEMORY_DUMP": f"""from assemblyline_v4_service.common.result import ResultMemoryDumpSection

section = ResultMemoryDumpSection('{title}')
section.add_line("http://evil.com")
section.add_line("cmd.exe /c net user")
{f"section.set_heuristic(1)" if with_heuristic else ""}
{f'section.add_tag("network.static.uri", "http://evil.com")' if with_tags else ""}
result.add_section(section)""",

        "GRAPH": f"""from assemblyline_v4_service.common.result import ResultGraphSection

section = ResultGraphSection('{title}')
# Colourmap heatmap: provide min/max and a list of float values
section.set_colormap(
    cmap_min=0, cmap_max=8,
    values=[3.2, 5.6, 7.9, 4.1, 6.8]
)
{f"section.set_heuristic(1)" if with_heuristic else ""}
result.add_section(section)""",

        "IMAGE": f"""from assemblyline_v4_service.common.result import ResultImageSection

section = ResultImageSection('{title}')
# Provide the path to the image file and an optional description
section.add_image(image_path, name="screenshot.png", description="Captured screenshot")
{f"section.set_heuristic(1)" if with_heuristic else ""}
result.add_section(section)""",

        "TIMELINE": f"""from assemblyline_v4_service.common.result import ResultTimelineSection

section = ResultTimelineSection('{title}')
section.add_node(
    title="File dropped",
    content="malware.exe written to disk",
    opposite="T+0s"
)
section.add_node(
    title="Network connection",
    content="Connected to 192.168.1.1:443",
    opposite="T+2s"
)
{f"section.set_heuristic(1)" if with_heuristic else ""}
result.add_section(section)""",

        "MULTI": f"""from assemblyline_v4_service.common.result import (
    ResultMultiSection, TextSectionBody, KVSectionBody
)

section = ResultMultiSection('{title}')
text_body = TextSectionBody()
text_body.add_line("Summary: suspicious activity detected")
section.add_section_part(text_body)
kv_body = KVSectionBody()
kv_body.set_item('confidence', 'high')
kv_body.set_item('score', 750)
section.add_section_part(kv_body)
{f"section.set_heuristic(1)" if with_heuristic else ""}
{f'section.add_tag("technique.obfuscation", "base64")' if with_tags else ""}
result.add_section(section)""",

        "SANDBOX": f"""from assemblyline_v4_service.common.result import (
    ResultSandboxSection, SandboxProcessItem, SandboxNetflowItem,
    SandboxSignatureItem, SandboxAttackItem
)

section = ResultSandboxSection('{title}')
section.add_process(SandboxProcessItem(
    image="malware.exe", pid=1234, ppid=500,
    command_line="malware.exe --run"
))
section.add_signature(SandboxSignatureItem(
    name="Suspicious API Calls", score=500,
    attacks=[SandboxAttackItem("T1059", "Command Execution", ["execution"])]
))
result.add_section(section)""",
    }

    code = snippets.get(section_type, f"# Section type {section_type} not yet implemented")

    return [TextContent(type="text", text=f"```python\n{code}\n```")]

async def validate_manifest(args: dict) -> list[TextContent]:
    """Validate service manifest"""
    import yaml

    try:
        manifest = yaml.safe_load(args["manifest_content"])
        issues = []

        # Required fields
        required = ["name", "version", "description", "stage", "category", "docker_config"]
        for field in required:
            if field not in manifest:
                issues.append(f"❌ Missing required field: {field}")

        # Validate stage
        valid_stages = ["FILTER", "EXTRACT", "CORE", "SECONDARY", "POST", "REVIEW"]
        if manifest.get("stage") not in valid_stages:
            issues.append(f"❌ Invalid stage. Must be one of: {', '.join(valid_stages)}")

        # Validate category
        valid_categories = ["Antivirus", "Dynamic Analysis", "External", "Extraction", "Filtering", "Internet Connected", "Networking", "Static Analysis"]
        if manifest.get("category") not in valid_categories:
            issues.append(f"❌ Invalid category. Must be one of: {', '.join(valid_categories)}")

        # Check heuristics
        if "heuristics" in manifest and manifest["heuristics"]:
            heur_ids = set()
            for heur in manifest["heuristics"]:
                if "heur_id" not in heur:
                    issues.append("❌ Heuristic missing heur_id")
                elif heur["heur_id"] in heur_ids:
                    issues.append(f"❌ Duplicate heuristic ID: {heur['heur_id']}")
                else:
                    heur_ids.add(heur["heur_id"])

                if "name" not in heur:
                    issues.append(f"❌ Heuristic {heur.get('heur_id', 'unknown')} missing name")
                if "description" not in heur:
                    issues.append(f"❌ Heuristic {heur.get('heur_id', 'unknown')} missing description")

        if issues:
            return [TextContent(type="text", text="## Validation Issues\n\n" + "\n".join(issues))]
        else:
            return [TextContent(type="text", text="✅ Service manifest is valid!")]

    except yaml.YAMLError as e:
        return [TextContent(type="text", text=f"❌ YAML parsing error:\n{str(e)}")]
    except Exception as e:
        return [TextContent(type="text", text=f"❌ Validation error:\n{str(e)}")]

async def get_al_version(args: dict) -> list[TextContent]:
    """Fetch AL release version from a Helm chart values.yaml"""
    import urllib.request
    import yaml

    DEFAULT_URL = (
        "https://raw.githubusercontent.com/CybercentreCanada/assemblyline-helm-chart"
        "/main/charts/assemblyline/values.yaml"
    )
    source = args.get("helm_chart_url", DEFAULT_URL)

    try:
        if source.startswith(("http://", "https://")):
            with urllib.request.urlopen(source, timeout=10) as resp:
                content = resp.read().decode()
        else:
            with open(source, "r") as f:
                content = f.read()

        data = yaml.safe_load(content)
        release = data.get("release", "unknown")
        svc_version = data.get("assemblylineServiceVersion", "unknown")

        return [TextContent(type="text", text=f"""\
## AL Release (from {source})

| Field | Value |
| --- | --- |
| `release` (base image tag) | `{release}` |
| `assemblylineServiceVersion` | `{svc_version}` |

**Suggested FROM line:**
```dockerfile
FROM cccs/assemblyline-v4-service-base:{release}
```

Ask the user whether to pin to `{release}` or keep the floating `:stable` tag,
then pass their choice as `al_base_version` to `create_service`.
""")]

    except Exception as e:
        return [TextContent(type="text", text=f"""\
Could not read Helm chart from `{source}`: {e}

Options:
- Provide a different URL or local path and retry
- Use `al_base_version: "stable"` (floating tag, always latest stable)
""")]


AL4_TAG_TAXONOMY = {
    "attribution": {
        "description": "Malware family attribution and actor tracking",
        "tags": {
            "attribution.actor": "Threat actor name (e.g. 'APT28')",
            "attribution.campaign": "Campaign identifier",
            "attribution.exploit": "Exploit name (e.g. 'CVE-2021-44228')",
            "attribution.family": "Malware family name (e.g. 'mirai', 'emotet')",
            "attribution.implant": "Implant/payload identifier",
            "attribution.network": "Attribution network label",
        }
    },
    "av": {
        "description": "Antivirus and scanner detection names",
        "tags": {
            "av.heuristic": "AV heuristic detection name",
            "av.virus_name": "AV detection/virus name (e.g. 'Trojan.GenericKD.1234')",
        }
    },
    "cert": {
        "description": "Certificate and signing information",
        "tags": {
            "cert.valid.from": "Certificate validity start date",
            "cert.valid.to": "Certificate expiry date",
        }
    },
    "code": {
        "description": "Source code and scripting indicators",
        "tags": {
            "code.base64": "Base64-encoded payload found in code",
            "code.calls_to": "Function/API name called by the code",
            "code.class": "Class name defined or used",
            "code.function": "Function name defined or used",
            "code.impersonating": "Legitimate binary the code impersonates",
            "code.string": "Significant string literal found in code",
        }
    },
    "dynamic": {
        "description": "Dynamic analysis / sandbox behavioral indicators",
        "tags": {
            "dynamic.mutex": "Mutex name created/opened at runtime",
            "dynamic.process.command_line": "Full command line of an observed process",
            "dynamic.process.file.name": "Executable filename of an observed process",
            "dynamic.registry.key": "Registry key read or written at runtime",
            "dynamic.signature.name": "Sandbox signature name that fired",
            "dynamic.ssh.fingerprint": "SSH host key fingerprint observed",
        }
    },
    "file": {
        "description": "Static file properties and embedded indicators",
        "tags": {
            "file.config": "Embedded configuration blob or path",
            "file.date.creation": "File creation timestamp embedded in metadata",
            "file.name": "Original filename (from metadata or embedded strings)",
            "file.path": "Full path embedded in the file",
            "file.pe.export.function": "PE exported function name",
            "file.pe.import.function": "PE imported function name",
            "file.pe.pdb_filename": "PDB debug path embedded in the PE",
            "file.pe.resources.language": "PE resource language identifier",
            "file.pe.sections.name": "PE section name (e.g. '.text', 'UPX0')",
            "file.pe.versions.description": "VersionInfo FileDescription field",
            "file.rule.yara": "YARA rule name that matched",
            "file.string.api": "Suspicious API string found via static analysis",
            "file.string.decoded": "Decoded string extracted from the file",
            "file.string.extracted": "Raw extracted string of interest",
        }
    },
    "info": {
        "description": "Informational / metadata tags",
        "tags": {
            "info.phone_number": "Phone number found in the file",
        }
    },
    "network": {
        "description": "Network indicators (domains, IPs, URIs)",
        "tags": {
            "network.dynamic.domain": "Domain contacted at runtime",
            "network.dynamic.ip": "IP address contacted at runtime",
            "network.dynamic.uri": "URI requested at runtime",
            "network.email.address": "Email address found (sender/recipient)",
            "network.port": "Network port number observed",
            "network.protocol": "Network protocol name (e.g. 'http', 'dns')",
            "network.static.domain": "Domain found via static analysis",
            "network.static.ip": "IP address found via static analysis",
            "network.static.uri": "URI found via static analysis",
        }
    },
    "source": {
        "description": "Source/origin tracking tags",
        "tags": {
            "source.country": "Country of origin (ISO 3166-1 alpha-2, e.g. 'RU')",
        }
    },
    "technique": {
        "description": "Malware techniques and evasion methods",
        "tags": {
            "technique.anti_disassembly": "Anti-disassembly technique name",
            "technique.comms_routine": "Communications routine descriptor",
            "technique.config": "Configuration technique descriptor",
            "technique.cryptocurrency": "Cryptocurrency wallet address or technique",
            "technique.keylogger": "Keylogger technique or indicator",
            "technique.macro": "Office macro technique indicator",
            "technique.obfuscation": "Obfuscation technique (e.g. 'base64', 'xor', 'rc4')",
            "technique.packer": "Packer name (e.g. 'upx', 'themida')",
            "technique.persistence": "Persistence mechanism name",
            "technique.shellcode": "Shellcode indicator or technique name",
        }
    },
    "vector": {
        "description": "Delivery vector and exploit chain tags",
        "tags": {
            "vector.macro.excel4": "Excel 4.0 macro (XLM) indicator",
            "vector.macro.word97": "Word 97 VBA macro indicator",
        }
    },
}

async def list_tags(args: dict) -> list[TextContent]:
    """Return AL4 tag taxonomy, optionally filtered by category"""
    filter_category = args.get("category")

    if filter_category:
        categories = {filter_category: AL4_TAG_TAXONOMY.get(filter_category)}
        if categories[filter_category] is None:
            return [TextContent(type="text", text=f"Unknown category: {filter_category}")]
    else:
        categories = AL4_TAG_TAXONOMY

    lines = ["# AL4 Tag Taxonomy\n"]
    lines.append("Use `section.add_tag(tag_name, value)` to apply tags to result sections.\n")

    for cat_name, cat_data in sorted(categories.items()):
        lines.append(f"\n## {cat_name}")
        lines.append(f"_{cat_data['description']}_\n")
        lines.append("| Tag | Description |")
        lines.append("| --- | --- |")
        for tag, desc in sorted(cat_data["tags"].items()):
            lines.append(f"| `{tag}` | {desc} |")

    lines.append("\n## Usage example")
    lines.append("```python")
    lines.append('section.add_tag("network.static.domain", "malicious.example.com")')
    lines.append('section.add_tag("technique.obfuscation", "base64")')
    lines.append('section.add_tag("attribution.family", "mirai")')
    lines.append("```")

    return [TextContent(type="text", text="\n".join(lines))]


async def _main():
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )

def main():
    import asyncio
    asyncio.run(_main())

if __name__ == "__main__":
    main()
