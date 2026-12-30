#!/usr/bin/env python3
"""Fail packaging when source/application/frontend version metadata diverges."""
import json,re,xml.etree.ElementTree as ET
from pathlib import Path
root=Path(__file__).resolve().parents[1]
version=(root/'VERSION').read_text(encoding='utf-8').strip()
assert re.fullmatch(r'\d+\.\d+\.\d+',version), 'Invalid numeric VERSION'
api=ET.parse(root/'src/WallForge.Api/WallForge.Api.csproj').findtext('.//Version')
manifest=json.loads((root/'frontend/package.json').read_text(encoding='utf-8'))
lock=json.loads((root/'frontend/package-lock.json').read_text(encoding='utf-8'))
assert api==manifest['version']==lock['version']==lock['packages']['']['version']==version, 'API/frontend/lock versions differ from VERSION'
html=(root/'frontend/src/app/app.component.html').read_text(encoding='utf-8')
sidebar=(root/'frontend/src/app/workspace-navigation.component.html').read_text(encoding='utf-8')
assert f'v{version} — versioned build' in html and f'v{version} — versioned build' in sidebar, 'UI build version differs from VERSION'
assert 'local candidate' not in html and 'local candidate' not in sidebar, 'UI must not assume publication channel'
print(version)
