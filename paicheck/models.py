"""Check model files on disk.

Formats such as .safetensors and .gguf store numbers only. Pickle-based formats
(.pkl, .pt, .pth, .ckpt, many .bin files) can run code the moment they are
loaded, and malicious ones have been found on public model hubs. This module
reads pickle opcodes WITHOUT loading the file, so scanning is safe.
"""

from __future__ import annotations

import hashlib
import io
import os
import pickletools
import zipfile

from .findings import Finding

SAFE_EXT = {".safetensors", ".gguf", ".onnx", ".tflite"}
PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dat"}
MODEL_EXT = SAFE_EXT | PICKLE_EXT | {".h5", ".keras", ".npy", ".npz"}

# Imports that let a pickle run commands, open network connections or execute code.
DANGEROUS = {
    "os": "*", "posix": "*", "nt": "*", "subprocess": "*", "pty": "*", "socket": "*",
    "shutil": "*", "runpy": "*", "importlib": "*", "webbrowser": "*", "ctypes": "*",
    "marshal": "*", "code": "*", "commands": "*", "requests": "*", "httpx": "*",
    "urllib": "*", "urllib.request": "*", "http.client": "*", "ftplib": "*", "smtplib": "*",
    "sys": "*", "pickle": "*", "_pickle": "*", "dill": "*", "types": {"FunctionType", "CodeType"},
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "breakpoint", "input"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "execfile", "file"},
}

# Imports that ordinary PyTorch / NumPy / scikit-learn checkpoints use.
KNOWN_SAFE_PREFIXES = (
    "torch.", "collections.OrderedDict", "collections.defaultdict", "numpy.", "_codecs.encode",
    "builtins.set", "builtins.frozenset", "builtins.dict", "builtins.list", "builtins.tuple",
    "builtins.bytearray", "builtins.slice", "builtins.complex", "builtins.float", "builtins.int",
    "sklearn.", "scipy.", "argparse.Namespace", "pathlib.", "transformers.", "tokenizers.",
)


def sha256(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pickle_globals(data: bytes) -> list[str]:
    """Return the 'module.name' imports a pickle stream would perform, without executing it."""
    found: list[str] = []
    strings: list[str] = []
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            name = op.name
            if name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
                        "SHORT_BINSTRING", "BINSTRING", "STRING"):
                strings.append(str(arg))
            elif name == "GLOBAL":  # protocol 0-3: arg is "module name"
                mod, _, attr = str(arg).partition(" ")
                found.append(f"{mod}.{attr}")
            elif name == "STACK_GLOBAL" and len(strings) >= 2:
                found.append(f"{strings[-2]}.{strings[-1]}")
            elif name in ("INST", "OBJ"):
                if arg:
                    mod, _, attr = str(arg).partition(" ")
                    found.append(f"{mod}.{attr}")
    except Exception as e:  # malformed or truncated stream: still report what we saw
        found.append(f"<unparseable pickle: {type(e).__name__}>")
    return found


def classify_global(g: str) -> str:
    """'dangerous', 'known' or 'unknown'."""
    if g.startswith("<unparseable"):
        return "unknown"
    mod, _, attr = g.rpartition(".")
    for dmod, names in DANGEROUS.items():
        if mod == dmod or mod.startswith(dmod + "."):
            if names == "*" or attr in names:
                return "dangerous"
    if g.startswith(KNOWN_SAFE_PREFIXES):
        return "known"
    return "unknown"


def _pickle_streams(path: str) -> list[tuple[str, bytes]]:
    """A file may be a raw pickle or a zip archive (PyTorch >= 1.6) holding *.pkl members."""
    streams = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.filename.endswith(".pkl") and info.file_size < 200 * 1024 * 1024:
                    streams.append((f"{path}!{info.filename}", zf.read(info)))
        return streams
    with open(path, "rb") as fh:
        head = fh.read(2)
        if head[:1] == b"\x80" or head[:1] in (b"(", b"]", b"}", b"c"):
            fh.seek(0)
            size = os.path.getsize(path)
            if size < 200 * 1024 * 1024:
                streams.append((path, fh.read()))
    return streams


def scan_paths(paths: list[str], do_hash: bool = True) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    manifest: dict = {}
    for root in paths:
        root = os.path.expanduser(root)
        if os.path.isfile(root):
            files = [root]
        else:
            files = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
        for fp in files:
            ext = os.path.splitext(fp)[1].lower()
            if ext not in MODEL_EXT:
                continue
            entry = {"size": os.path.getsize(fp), "format": ext}
            if do_hash:
                entry["sha256"] = sha256(fp)
            manifest[fp] = entry
            if ext in SAFE_EXT:
                continue
            streams = _pickle_streams(fp) if ext in PICKLE_EXT else []
            if not streams:
                continue
            all_globals = sorted({g for _, data in streams for g in pickle_globals(data)})
            bad = [g for g in all_globals if classify_global(g) == "dangerous"]
            unknown = [g for g in all_globals if classify_global(g) == "unknown"]
            entry["pickle_imports"] = all_globals
            if bad:
                findings.append(Finding("models.pickle.dangerous_import", "critical",
                                        "Model file contains code that runs when it is loaded",
                                        "This pickle-based file imports functions that can run commands or reach the "
                                        "network: " + ", ".join(bad),
                                        "Do not load it. Delete it, find where it came from, and get the model in "
                                        ".safetensors or .gguf format from a trusted publisher.",
                                        fp, {"imports": bad}))
            elif unknown:
                findings.append(Finding("models.pickle.unknown_import", "medium",
                                        "Model file imports code that isn't on the known-safe list",
                                        "Review these imports before loading: " + ", ".join(unknown[:12]),
                                        "Prefer a .safetensors version, or load with torch.load(weights_only=True).",
                                        fp, {"imports": unknown}))
            else:
                findings.append(Finding("models.pickle.format", "low",
                                        "Model is stored in a format that can carry code",
                                        "No dangerous imports found, but pickle-based files can run code when loaded.",
                                        "Convert to .safetensors where possible and load with weights_only=True.", fp))
    return findings, manifest
