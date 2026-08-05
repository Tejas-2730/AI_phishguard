"""Audit script: Find all HTTP client usages in src/"""
import os
import re

http_patterns = [
    ('requests', r'(import requests|from requests\.)'),
    ('urllib', r'(import urllib|from urllib\.|import urllib3|from urllib3\.)'),
    ('httpx', r'(import httpx|from httpx\.)'),
    ('aiohttp', r'(import aiohttp|from aiohttp\.)'),
    ('IntelligenceHttpClient', r'IntelligenceHttpClient'),
]

print("=" * 80)
print("HTTP CLIENT AUDIT")
print("=" * 80)

for root, dirs, files in os.walk('src'):
    if '__pycache__' in root or 'venv' in root:
        continue
    for f in sorted(files):
        if not f.endswith('.py'):
            continue
        path = os.path.join(root, f)
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
                content = fh.read()
            for label, pattern in http_patterns:
                matches = re.finditer(pattern, content, re.MULTILINE)
                for m in matches:
                    line_num = content[:m.start()].count('\n') + 1
                    line = content.split('\n')[line_num - 1].strip()
                    print(f"  [{label:>25s}] {path}:{line_num}: {line}")
        except Exception as e:
            print(f"  ERROR reading {path}: {e}")

print()
print("=" * 80)
print("CACHE FILES AUDIT")
print("=" * 80)

for root, dirs, files in os.walk('src'):
    if '__pycache__' in root or 'venv' in root:
        continue
    for f in sorted(files):
        if 'cache' in f.lower() and f.endswith('.py'):
            print(f"  {os.path.join(root, f)}")

print()
print("=" * 80)
print("SERVICE TREE")
print("=" * 80)

def print_tree(startpath):
    for root, dirs, files in os.walk(startpath):
        if '__pycache__' in root or '__pycache__' in str(root):
            continue
        level = root.replace(startpath, '').count(os.sep)
        indent = ' ' * 2 * level
        print(f"{indent}{os.path.basename(root)}/")
        subindent = ' ' * 2 * (level + 1)
        for f in sorted(f for f in files if f.endswith('.py') and f != '__init__.py'):
            print(f"{subindent}{f}")

print_tree('src/services')
