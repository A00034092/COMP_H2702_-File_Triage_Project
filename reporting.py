# reporting.py | console output, TXT and JSON reports

import json

HOW_TO_READ = [
    "KNOWN means the file is byte-for-byte identical to a reference sample. It proves identity,",
    "not safety: a known tool can still be misused, and the reference list is only as good as its source.",
    "UNKNOWN means the hash is not in the reference list. It is not evidence of malicious intent;",
    "even a one-byte change produces a completely different SHA-256 (avalanche effect).",
    "Duplicate groups reveal identical content hidden behind different filenames.",
    "Plugin findings (file type, YARA) are indicators that need human context, not verdicts."
]


def count_values(results, key):
    counts = {}
    for record in results:
        value = record[key]
        if value not in counts:
            counts[value] = 0
        counts[value] += 1
    return counts


# same lines are used for the console and the txt file
def build_report_lines(results, duplicates, run_info):
    status = count_values(results, "status")
    priority = count_values(results, "priority")

    lines = []
    lines.append("=" * 90)
    lines.append("COMP H2702 - FILE TRIAGE & HASH ANALYSIS REPORT")
    lines.append("=" * 90)
    lines.append(f"Generated: {run_info['generated']}")
    lines.append(f"Target folder: {run_info['target_folder']}")
    lines.append(f"Reference file: {run_info['reference_file']} "
                 f"(valid hashes: {run_info['reference_hashes_loaded']}, "
                 f"rejected rows: {run_info['reference_rows_rejected']})")
    lines.append(f"Plugins: {run_info['plugins']}")
    lines.append(f"Files analysed: {len(results)} | KNOWN {status.get('KNOWN', 0)} | "
                 f"UNKNOWN {status.get('UNKNOWN', 0)} | ERROR {status.get('ERROR', 0)}")
    lines.append(f"Review priority: HIGH {priority.get('HIGH', 0)} | MEDIUM {priority.get('MEDIUM', 0)} | "
                 f"LOW {priority.get('LOW', 0)}")
    lines.append("")

    lines.append("-" * 90)
    lines.append("RANKED FILE RESULTS (highest priority first)")
    lines.append("-" * 90)
    for record in results:
        lines.append(f"[{record['priority']}] {record['filename']}")
        lines.append(f"    Extension: {record['extension']}")
        lines.append(f"    Size (bytes): {record['size_bytes']}")
        lines.append(f"    Modified: {record['last_modified']}")
        lines.append(f"    SHA-256: {record['sha256']}")
        lines.append(f"    Status: {record['status']} - {record['label']}")
        for finding in record["findings"]:
            lines.append(f"    Finding: [{finding['severity']}] {finding['plugin']}: {finding['message']}")
        lines.append(f"    Analyst note: {record['analyst_note']}")
        lines.append("")

    lines.append("-" * 90)
    lines.append("DUPLICATE CONTENT (same SHA-256, different filenames)")
    lines.append("-" * 90)
    if len(duplicates) == 0:
        lines.append("No duplicate hashes detected.")
    for file_hash, names in duplicates.items():
        lines.append(f"{len(names)} files share {file_hash}")
        lines.append(f"    {names}")
    lines.append("")

    lines.append("-" * 90)
    lines.append("HOW TO READ THESE RESULTS")
    lines.append("-" * 90)
    for line in HOW_TO_READ:
        lines.append(line)
    lines.append("=" * 90)
    return lines


def print_report(results, duplicates, run_info):
    print()
    for line in build_report_lines(results, duplicates, run_info):
        print(line)
    print()


def save_txt_report(results, duplicates, run_info, path):
    with open(path, "w", encoding="utf-8") as file:
        for line in build_report_lines(results, duplicates, run_info):
            file.write(line + "\n")


def save_json_report(results, duplicates, run_info, path):
    report = {
        "run": run_info,
        "status_counts": count_values(results, "status"),
        "priority_counts": count_values(results, "priority"),
        "duplicate_groups": duplicates,
        "files": results
    }
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)


# txt and json are saved separately so one error doesn't stop the other
def save_reports(results, duplicates, run_info, folder):
    try:
        folder.mkdir(exist_ok=True)
    except OSError as error:
        print("Cannot create the reports folder -", error)
        return

    try:
        save_txt_report(results, duplicates, run_info, folder / "triage_report.txt")
        print("Report saved: reports/triage_report.txt")
    except OSError as error:
        print("Cannot save the TXT report -", error)

    try:
        save_json_report(results, duplicates, run_info, folder / "triage_report.json")
        print("Report saved: reports/triage_report.json")
    except OSError as error:
        print("Cannot save the JSON report -", error)
