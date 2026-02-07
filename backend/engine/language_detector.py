from pathlib import Path

EXTENSION_MAP = {
    ".php": "php",
    ".phtml": "php",
    ".inc": "php",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".py": "python",
    ".pyw": "python",
    ".rb": "ruby",
    ".erb": "ruby",
    ".java": "java",
    ".jsp": "java",
    ".c": "c",
    ".cpp": "c",
    ".h": "c",
}

SUPPORTED_LANGUAGES = {"php", "javascript", "python", "ruby", "java"}


def detect_language_from_file(file_path: str) -> str | None:
    ext = Path(file_path).suffix.lower()
    return EXTENSION_MAP.get(ext)


def detect_language_from_code(code: str) -> str | None:
    markers = {
        "php": ["<?php", "$_GET", "$_POST", "$_REQUEST", "->", "=>"],
        "javascript": ["const ", "let ", "var ", "function ", "require(", "import ", "=>", "console.log"],
        "python": ["def ", "import ", "from ", "class ", "print(", "self.", "__init__"],
        "ruby": ["def ", "end\n", "puts ", "require ", "class ", "attr_accessor", "do |"],
        "java": ["public class", "private ", "protected ", "System.out", "import java.", "void "],
    }

    scores: dict[str, int] = {}
    for lang, keywords in markers.items():
        score = sum(1 for kw in keywords if kw in code)
        if score > 0:
            scores[lang] = score

    if not scores:
        return None
    return max(scores, key=scores.get)


def detect_language(file_path: str | None = None, code: str | None = None) -> str | None:
    if file_path:
        lang = detect_language_from_file(file_path)
        if lang:
            return lang
    if code:
        return detect_language_from_code(code)
    return None
