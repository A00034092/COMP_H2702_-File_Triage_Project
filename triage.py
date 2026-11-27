# triage.py | file triage and hash analysis (Scenario C)
# run: python triage.py [folder] [reference_csv]

from pathlib import Path
from datetime import datetime
import csv
import hashlib
import re
import sys

import plugin_manager
import reporting

BASE = Path(__file__).resolve().parent
SKIP_NAMES = ["README.txt"]

STATUS_POINTS = {"KNOWN": 0, "UNKNOWN": 2, "ERROR": 2}
SEVERITY_POINTS = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


# reads sha256,label rows into {hash: label}, bad rows are skipped
def load_reference_hashes(reference_file):
    reference_hashes = {}
    rejected = 0
    pattern = r"^[0-9a-f]{64}$"

    if not reference_file.is_file():
        print("Reference file not found:", reference_file.name, "- every file will be UNKNOWN")
        return reference_hashes, rejected

    try:
        with open(reference_file, "r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            if reader.fieldnames is None or "sha256" not in reader.fieldnames:
                print("Reference file has no sha256 column:", reference_file.name)
                return reference_hashes, rejected

            # start=2 because line 1 is the header
            for line_number, row in enumerate(reader, start=2):
                file_hash = (row["sha256"] or "").strip().lower()
                label = (row.get("label") or "").strip()

                # empty line
                if file_hash == "" and label == "":
                    continue

                if not re.search(pattern, file_hash):
                    print(f"Invalid SHA-256 on line {line_number} of {reference_file.name}: '{file_hash}' (ignored)")
                    rejected += 1
                    continue

                if label == "":
                    label = "Reference sample"
                reference_hashes[file_hash] = label

    except OSError as error:
        print("Cannot read the reference file -", error)

    except (UnicodeDecodeError, csv.Error) as error:
        print("The reference file is not a valid CSV -", error)

    return reference_hashes, rejected


def hash_file(filepath, hash_algo="sha256"):
    hash_obj = hashlib.new(hash_algo)

    # rb because the hash is calculated from bytes
    try:
        with open(filepath, "rb") as f:
            file_data = f.read()
    except PermissionError:
        print("Permission denied, cannot hash", filepath.name)
        return None
    except OSError as error:
        print("Cannot hash", filepath.name, "-", error)
        return None

    hash_obj.update(file_data)
    return hash_obj.hexdigest()


def get_metadata(path):
    record = {
        "filename": path.name,
        "extension": path.suffix.lower() or "none",
        "size_bytes": 0,
        "last_modified": "Not available"
    }

    try:
        info = path.stat()
        record["size_bytes"] = info.st_size
        record["last_modified"] = datetime.fromtimestamp(info.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError as error:
        print("Cannot read", path.name, "-", error)

    return record


# skip README.txt and the reference csv itself
def find_files(folder, reference_file):
    files = []
    for path in sorted(folder.glob("*")):
        if path.is_file() and path.name not in SKIP_NAMES and path.name != reference_file.name:
            files.append(path)
    return files


def classify_file(record, file_hash, reference_hashes):
    if file_hash is None:
        record["sha256"] = "ERROR_HASHING"
        record["status"] = "ERROR"
        record["label"] = "File could not be read"
    elif file_hash in reference_hashes:
        record["sha256"] = file_hash
        record["status"] = "KNOWN"
        record["label"] = reference_hashes[file_hash]
    else:
        record["sha256"] = file_hash
        record["status"] = "UNKNOWN"
        record["label"] = "No reference match"


# same hash = same content, even if the names are different
def find_duplicates(results):
    files_by_hash = {}
    for record in results:
        if record["status"] == "ERROR":
            continue
        file_hash = record["sha256"]
        if file_hash not in files_by_hash:
            files_by_hash[file_hash] = []
        files_by_hash[file_hash].append(record["filename"])

    duplicates = {}
    for file_hash, names in files_by_hash.items():
        if len(names) > 1:
            duplicates[file_hash] = names
    return duplicates


# score = status points + worst finding
# 4+ HIGH, 2-3 MEDIUM, 0-1 LOW
def calculate_risk(record):
    worst = 0
    for finding in record["findings"]:
        points = SEVERITY_POINTS[finding["severity"]]
        if points > worst:
            worst = points

    score = STATUS_POINTS[record["status"]] + worst

    if score >= 4:
        priority = "HIGH"
    elif score >= 2:
        priority = "MEDIUM"
    else:
        priority = "LOW"
    return score, priority


def write_analyst_note(record, duplicates):
    if record["status"] == "KNOWN":
        note = "Identical to reference sample '" + record["label"] + "'"
    elif record["status"] == "UNKNOWN":
        note = "Not in the reference list - review it; UNKNOWN does not mean malicious"
    else:
        note = "File could not be hashed - check permissions and run again"

    if record["sha256"] in duplicates:
        for name in duplicates[record["sha256"]]:
            if name != record["filename"]:
                note = note + "; same content as " + name

    severities = []
    for finding in record["findings"]:
        severities.append(finding["severity"])

    if "HIGH" in severities or "MEDIUM" in severities:
        note = note + "; plugin checks raised an indicator worth inspecting"
    elif record["status"] == "UNKNOWN" and "LOW" in severities:
        note = note + "; content resembles a known file, so it may be a modified copy"

    return note


def analyse_folder(folder, reference_file, reference_hashes, plugins):
    results = []
    for path in find_files(folder, reference_file):
        record = get_metadata(path)
        file_hash = hash_file(path)
        classify_file(record, file_hash, reference_hashes)

        if record["status"] == "ERROR":
            record["findings"] = []
        else:
            record["findings"] = plugin_manager.run_plugins(plugins, path, record)

        results.append(record)
    return results


# HIGH first, then MEDIUM, then LOW
def rank_results(results, duplicates):
    for record in results:
        score, priority = calculate_risk(record)
        record["risk_score"] = score
        record["priority"] = priority
        record["analyst_note"] = write_analyst_note(record, duplicates)

    ranked = []
    for level in ["HIGH", "MEDIUM", "LOW"]:
        for record in results:
            if record["priority"] == level:
                ranked.append(record)
    return ranked


def main():
    # defaults, can be changed from the command line
    target_name = "data"
    reference_name = "data/hashes_reference.csv"
    if len(sys.argv) > 1:
        target_name = sys.argv[1]
    if len(sys.argv) > 2:
        reference_name = sys.argv[2]

    folder = BASE / target_name
    reference_file = BASE / reference_name

    print("Starting file triage...")
    print("Target folder:", target_name)
    print("Reference hashes:", reference_name)

    if not folder.is_dir():
        print("Folder not found:", target_name)
        print("No files were processed. Check the folder name and try again.")
        return

    reference_hashes, rejected = load_reference_hashes(reference_file)
    print(f"Reference hashes loaded: {len(reference_hashes)} valid, {rejected} rejected")

    plugins = plugin_manager.load_plugins()
    plugin_names = []
    for module in plugins:
        plugin_names.append(plugin_manager.plugin_name(module))
    print(f"Discovered {len(plugins)} plugin(s): {plugin_names}")

    results = analyse_folder(folder, reference_file, reference_hashes, plugins)
    if len(results) == 0:
        print("The folder has no files to check.")
        return

    duplicates = find_duplicates(results)
    results = rank_results(results, duplicates)

    run_info = {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_folder": target_name,
        "reference_file": reference_name,
        "reference_hashes_loaded": len(reference_hashes),
        "reference_rows_rejected": rejected,
        "plugins": plugin_names
    }

    reporting.print_report(results, duplicates, run_info)
    reporting.save_reports(results, duplicates, run_info, BASE / "reports")
    print("Triage completed.")


if __name__ == "__main__":
    main()
