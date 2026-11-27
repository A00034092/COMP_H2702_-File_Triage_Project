# file_type_plugin.py - checks the real file type against the extension

PLUGIN_NAME = "File Type Check"

TEXT_EXTENSIONS = [".txt", ".csv", ".log", ".md", ".json", ".xml", ".ini"]

SIGNATURES = [
    {"magic": b"MZ", "type": "Windows executable (PE)", "extensions": [".exe", ".dll", ".sys", ".scr"]},
    {"magic": b"\x7fELF", "type": "Linux executable (ELF)", "extensions": ["none", ".elf", ".so", ".bin"]},
    {"magic": b"%PDF", "type": "PDF document", "extensions": [".pdf"]},
    {"magic": b"PK\x03\x04", "type": "ZIP archive / Office document", "extensions": [".zip", ".docx", ".xlsx", ".pptx", ".jar"]},
    {"magic": b"\x89PNG", "type": "PNG image", "extensions": [".png"]},
    {"magic": b"\xff\xd8\xff", "type": "JPEG image", "extensions": [".jpg", ".jpeg"]}
]


def run(path, record):
    extension = record["extension"]

    try:
        with path.open("rb") as f:
            header = f.read(4096)
    except OSError as error:
        return [{"severity": "INFO", "message": f"Could not read file header: {error}"}]

    # e.g. MZ at the start of invoice.txt means it is really an exe
    for signature in SIGNATURES:
        if header.startswith(signature["magic"]):
            if extension in signature["extensions"]:
                return [{"severity": "INFO", "message": f"Content is {signature['type']}, consistent with '{extension}'"}]
            return [{"severity": "HIGH", "message": f"Extension mismatch: content looks like {signature['type']} but file is named '{extension}'"}]

    # no null bytes, so it's probably text
    if b"\x00" not in header:
        return [{"severity": "INFO", "message": "Content is plain text"}]

    if extension in TEXT_EXTENSIONS:
        return [{"severity": "MEDIUM", "message": f"Named as text ('{extension}') but contains binary data"}]

    return [{"severity": "INFO", "message": "Binary data with no recognised file signature"}]
