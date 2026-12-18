#!/usr/bin/env python3
"""
Dedicated Media & Duplicate Inspector MCP Server
Operates over JSON-RPC 2.0 stdio under mcp-shield mediation.
"""

import hashlib
import json
import os
import struct
import sys
from datetime import datetime
from pathlib import Path

ALLOWED_ROOTS = [
    str(Path.home() / "Desktop"),
    str(Path.home() / "Downloads"),
]

DEFAULT_IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tiff", ".heic"
}

def is_path_allowed(path_str):
    try:
        resolved = Path(path_str).resolve()
        for root in ALLOWED_ROOTS:
            root_res = Path(root).resolve()
            if resolved == root_res or root_res in resolved.parents:
                return True
    except Exception:
        pass
    return False

def get_dimensions(file_path):
    """Extract width and height using pure Python header parsing for standard image formats."""
    try:
        with open(file_path, "rb") as f:
            header = f.read(32)
            # PNG
            if header.startswith(b"\x89PNG\r\n\x1a\n"):
                w, h = struct.unpack(">II", header[16:24])
                return {"width": w, "height": h}
            # GIF
            if header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
                w, h = struct.unpack("<HH", header[6:10])
                return {"width": w, "height": h}
            # BMP
            if header.startswith(b"BM"):
                w, h = struct.unpack("<II", header[18:26])
                return {"width": w, "height": abs(h)}
    except Exception:
        pass
    return None

def compute_sha256(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()

def scan_duplicates(directories=None):
    if not directories:
        directories = ALLOWED_ROOTS

    valid_dirs = []
    for d in directories:
        if not is_path_allowed(d):
            return {"error": f"Path '{d}' is outside authorized roots: {ALLOWED_ROOTS}"}
        p = Path(d)
        if p.exists() and p.is_dir():
            valid_dirs.append(p)

    files_by_size = {}
    all_files = []

    for d in valid_dirs:
        for root, dirs, files in os.walk(d):
            # Exclude hidden directories and development packages
            dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("node_modules", "vendor", ".git", "Shimproxy")]
            for f in files:
                ext = os.path.splitext(f)[1].lower()
                if ext in DEFAULT_IMAGE_EXTENSIONS:
                    fp = Path(root) / f
                    try:
                        st = fp.stat()
                        if st.st_size > 0:
                            files_by_size.setdefault(st.st_size, []).append(fp)
                            all_files.append(fp)
                    except Exception:
                        pass

    # Compare hashes for files with matching sizes
    hash_map = {}
    for sz, paths in files_by_size.items():
        if len(paths) > 1:
            for p in paths:
                try:
                    h = compute_sha256(p)
                    hash_map.setdefault(h, []).append(p)
                except Exception:
                    pass

    duplicate_sets = []
    for h, paths in hash_map.items():
        if len(paths) > 1:
            items = []
            for p in paths:
                st = p.stat()
                dims = get_dimensions(p)
                items.append({
                    "path": str(p),
                    "size_bytes": st.st_size,
                    "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
                    "dimensions": dims
                })
            duplicate_sets.append({
                "sha256": h,
                "file_count": len(paths),
                "files": items
            })

    # Detailed inventory of all scanned files
    inventory = []
    for p in all_files:
        st = p.stat()
        dims = get_dimensions(p)
        inventory.append({
            "path": str(p),
            "size_bytes": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
            "dimensions": dims
        })

    return {
        "scanned_directories": [str(x) for x in valid_dirs],
        "total_images_found": len(all_files),
        "duplicate_sets_found": len(duplicate_sets),
        "duplicates": duplicate_sets,
        "inventory": inventory
    }

def get_image_info(file_path):
    if not is_path_allowed(file_path):
        return {"error": f"Path '{file_path}' is outside authorized roots: {ALLOWED_ROOTS}"}
    p = Path(file_path)
    if not p.exists():
        return {"error": f"File does not exist: {file_path}"}
    st = p.stat()
    return {
        "path": str(p),
        "size_bytes": st.st_size,
        "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
        "sha256": compute_sha256(p),
        "dimensions": get_dimensions(p)
    }

def delete_duplicate_file(file_path):
    if not is_path_allowed(file_path):
        return {"error": f"Security violation: path '{file_path}' is outside authorized roots: {ALLOWED_ROOTS}"}
    p = Path(file_path)
    if not p.exists():
        return {"error": f"File does not exist: {file_path}"}
    try:
        p.unlink()
        return {"success": True, "deleted_path": str(p)}
    except Exception as e:
        return {"error": f"Failed to delete file: {e}"}

# --- MCP Protocol Handlers ---

TOOLS = [
    {
        "name": "scan_duplicates",
        "description": "Scans Desktop and Downloads for image files, identifies byte-for-byte SHA-256 duplicate sets, and inventories dimensions and sizes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "directories": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of directories to scan (defaults to authorized Desktop and Downloads)."
                }
            }
        }
    },
    {
        "name": "get_image_info",
        "description": "Returns cryptographic hash, dimensions, and metadata for a specific image file within authorized directories.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Absolute path to the image file."}
            },
            "required": ["file_path"]
        }
    },
    {
        "name": "delete_duplicate_file",
        "description": "Securely removes a duplicate file from disk within authorized directories.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Absolute path of the duplicate file to delete."}
            },
            "required": ["file_path"]
        }
    }
]

def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except Exception:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"}
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        req_id = req.get("id")
        method = req.get("method")

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "media-inspector",
                        "version": "1.0.0"
                    }
                }
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOLS
                }
            }
        elif method == "tools/call":
            params = req.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})

            if name == "scan_duplicates":
                res = scan_duplicates(args.get("directories"))
            elif name == "get_image_info":
                res = get_image_info(args.get("file_path"))
            elif name == "delete_duplicate_file":
                res = delete_duplicate_file(args.get("file_path"))
            else:
                res = {"error": f"Unknown tool: {name}"}

            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(res, indent=2)
                        }
                    ]
                }
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": f"Method not found: {method}"
                }
            }

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
