# md5_plugin.py | copy into plugins/ to turn it on

import hashlib

PLUGIN_NAME = "MD5 Hash"


def run(path, record):
    try:
        data = path.read_bytes()
    except OSError as error:
        return [{"severity": "INFO", "message": f"Could not read file: {error}"}]

    # md5 only for lookups, sha256 is the main hash
    md5 = hashlib.md5(data).hexdigest()
    return [{"severity": "INFO", "message": f"MD5 {md5} (legacy hash, for lookups only)"}]
