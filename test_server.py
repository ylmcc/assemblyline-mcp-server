#!/usr/bin/env python3
"""Test script for the Assemblyline MCP server"""

import asyncio
import json
from al_service_mcp.server import create_service, add_heuristic, generate_result_section_code, validate_manifest

async def test_create_service():
    """Test creating a basic service"""
    print("=" * 60)
    print("TEST: create_service")
    print("=" * 60)

    args = {
        "name": "TestScanner",
        "description": "A test malware scanner service",
        "docker_registry": "myorg",
        "stage": "CORE",
        "category": "Static Analysis",
        "result_sections": ["TEXT", "KEY_VALUE", "TABLE"],
        "python_packages": ["yara-python", "pefile"]
    }

    result = await create_service(args)
    print(result[0].text)
    print("\n")

async def test_create_service_default_registry():
    """Test creating a service with default registry"""
    print("=" * 60)
    print("TEST: create_service with default ${REGISTRY}")
    print("=" * 60)

    args = {
        "name": "DefaultService",
        "description": "Service using default registry",
        "result_sections": ["TEXT"]
    }

    result = await create_service(args)
    print(result[0].text)
    print("\n")

async def test_add_heuristic():
    """Test adding a heuristic"""
    print("=" * 60)
    print("TEST: add_heuristic")
    print("=" * 60)

    args = {
        "heur_id": 5,
        "name": "Packed executable detected",
        "description": "The file appears to be packed or obfuscated",
        "score": 500,
        "attack_id": "T1027",
        "max_score": 1000
    }

    result = await add_heuristic(args)
    print(result[0].text)
    print("\n")

async def test_generate_result_sections():
    """Test generating different result section types"""
    print("=" * 60)
    print("TEST: generate_result_section_code")
    print("=" * 60)

    section_types = ["TEXT", "TABLE", "PROCESS_TREE", "SANDBOX"]

    for section_type in section_types:
        args = {
            "section_type": section_type,
            "section_title": f"Example {section_type} Section",
            "with_heuristic": True,
            "with_tags": True
        }
        result = await generate_result_section_code(args)
        print(f"\n{section_type} Section:")
        print(result[0].text)
    print("\n")

async def test_validate_manifest():
    """Test manifest validation"""
    print("=" * 60)
    print("TEST: validate_manifest (valid)")
    print("=" * 60)

    valid_manifest = """
name: TestService
version: 1.0
description: A test service
stage: CORE
category: Static Analysis
docker_config:
  image: test/service:latest
  cpu_cores: 1.0
  ram_mb: 512
"""

    result = await validate_manifest({"manifest_content": valid_manifest})
    print(result[0].text)

    print("=" * 60)
    print("TEST: validate_manifest (invalid)")
    print("=" * 60)

    invalid_manifest = """
name: TestService
description: Missing required fields
stage: INVALID_STAGE
"""

    result = await validate_manifest({"manifest_content": invalid_manifest})
    print(result[0].text)
    print("\n")

async def main():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("ASSEMBLYLINE MCP SERVER TESTS")
    print("=" * 60 + "\n")

    await test_create_service()
    await test_create_service_default_registry()
    await test_add_heuristic()
    await test_generate_result_sections()
    await test_validate_manifest()

    print("=" * 60)
    print("ALL TESTS COMPLETED")
    print("=" * 60)

if __name__ == "__main__":
    asyncio.run(main())
