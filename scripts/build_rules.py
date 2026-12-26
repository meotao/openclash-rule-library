#!/usr/bin/env python3
import argparse
from pathlib import Path
from rules import generate

parser = argparse.ArgumentParser()
parser.add_argument('--offline', action='store_true')
parser.add_argument('--category', choices=['all', 'appleflow', 'apple', 'ads', 'privacy', 'protection', 'ai', 'microsoft', 'media'], default='all')
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
counts = generate(root, offline=args.offline, category=args.category)
for name, count in counts.items():
    print(f"{name}: {count}")
