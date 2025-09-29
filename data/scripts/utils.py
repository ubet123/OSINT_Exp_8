# scripts/utils.py
import os
import json
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

def env(key, default=None):
    """Get environment variable"""
    return os.getenv(key, default)

def ensure_dir(directory):
    """Create directory if it doesn't exist"""
    if not os.path.exists(directory):
        os.makedirs(directory, exist_ok=True)

def read_jsonl(filepath):
    """Read JSONL file and return list of objects"""
    data = []
    if os.path.exists(filepath):
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    data.append(json.loads(line.strip()))
    return data

def write_jsonl(filepath, data):
    """Write list of objects to JSONL file"""
    ensure_dir(os.path.dirname(filepath))
    with open(filepath, 'w', encoding='utf-8') as f:
        for obj in data:
            f.write(json.dumps(obj, ensure_ascii=False) + '\n')